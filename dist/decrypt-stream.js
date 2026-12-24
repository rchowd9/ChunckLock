import fs from "node:fs";
import path from "node:path";
import sodium from "libsodium-wrappers-sumo";
import { buildAad, decodeHeader, MAGIC } from "./format.js";
import { deriveStreamKey } from "./keyfile.js";
export async function decryptFileStreaming(inputPath, outputPath, passphrase, keyfilePath) {
    await sodium.ready;
    const headerLen = MAGIC.length +
        16 +
        sodium.crypto_pwhash_SALTBYTES +
        sodium.crypto_secretstream_xchacha20poly1305_HEADERBYTES;
    const inStream = fs.createReadStream(inputPath, { highWaterMark: 256 * 1024 });
    const outStream = fs.createWriteStream(outputPath);
    let buffer = Buffer.alloc(0);
    let state = null;
    let key = null;
    let aad = null;
    let sawFinal = false;
    const cleanupAndFail = (err) => {
        if (key)
            sodium.memzero(key);
        outStream.destroy();
        inStream.destroy();
        throw err;
    };
    try {
        for await (const chunk of inStream) {
            buffer = Buffer.concat([buffer, chunk]);
            if (!state) {
                if (buffer.length < headerLen)
                    continue;
                const { meta } = decodeHeader(buffer.subarray(0, headerLen), sodium);
                buffer = Buffer.from(buffer.subarray(headerLen));
                key = await deriveStreamKey({
                    passphrase,
                    salt: meta.salt,
                    opsLimit: meta.opsLimit,
                    memLimit: meta.memLimit,
                    keyfilePath,
                });
                state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(meta.streamHeader, key);
                aad = buildAad(path.basename(outputPath));
            }
            while (buffer.length >= 4) {
                const frameLen = buffer.readUInt32BE(0);
                if (buffer.length < 4 + frameLen)
                    break;
                const cipherFrame = new Uint8Array(buffer.subarray(4, 4 + frameLen));
                buffer = Buffer.from(buffer.subarray(4 + frameLen));
                if (sawFinal) {
                    cleanupAndFail(new Error("Trailing ciphertext frames after TAG_FINAL"));
                }
                const pulled = sodium.crypto_secretstream_xchacha20poly1305_pull(state, cipherFrame, aad);
                if (pulled === false) {
                    return cleanupAndFail(new Error("Authentication failed: corrupted frame, wrong AAD, or bad credentials"));
                }
                outStream.write(Buffer.from(pulled.message));
                if (pulled.tag === sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
                    sawFinal = true;
                }
            }
        }
        if (!state || !sawFinal || buffer.length !== 0) {
            cleanupAndFail(new Error("Incomplete stream or missing TAG_FINAL"));
        }
        if (key)
            sodium.memzero(key);
        await new Promise((resolve, reject) => {
            outStream.on("finish", resolve);
            outStream.on("error", reject);
            outStream.end();
        });
    }
    catch (err) {
        if (key)
            sodium.memzero(key);
        throw err;
    }
}
