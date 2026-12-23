import fs from "node:fs";
import path from "node:path";
import sodium from "libsodium-wrappers-sumo";
import { buildAad, CHUNK_SIZE, encodeHeader } from "./format.js";

export async function encryptFile(
  inputPath: string,
  outputPath: string,
  passphrase: string
): Promise<void> {
  await sodium.ready;

  const salt = sodium.randombytes_buf(sodium.crypto_pwhash_SALTBYTES);
  const opsLimit = sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE;
  const memLimit = sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE;

  const key = sodium.crypto_pwhash(
    sodium.crypto_secretstream_xchacha20poly1305_KEYBYTES,
    passphrase,
    salt,
    opsLimit,
    memLimit,
    sodium.crypto_pwhash_ALG_ARGON2ID13
  );

  const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(key);
  const aad = buildAad(path.basename(inputPath));

  const outStream = fs.createWriteStream(outputPath);
  const headerBuf = encodeHeader({
    salt,
    opsLimit,
    memLimit,
    streamHeader: header,
  });
  outStream.write(headerBuf);

  const inStream = fs.createReadStream(inputPath, { highWaterMark: CHUNK_SIZE });
  let pending = Buffer.alloc(0);

  const writeFrame = (plainChunk: Uint8Array, isFinal: boolean) => {
    const tag = isFinal
      ? sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL
      : sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;

    const cipherChunk = sodium.crypto_secretstream_xchacha20poly1305_push(
      state,
      plainChunk,
      aad,
      tag
    );

    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(cipherChunk.length, 0);
    outStream.write(lenBuf);
    outStream.write(Buffer.from(cipherChunk));
  };

  for await (const raw of inStream) {
    pending = Buffer.concat([pending, raw as Buffer]);
    while (pending.length > CHUNK_SIZE) {
      const slice = pending.subarray(0, CHUNK_SIZE);
      pending = Buffer.from(pending.subarray(CHUNK_SIZE));
      writeFrame(slice, false);
    }
  }

  writeFrame(pending, true);
  sodium.memzero(key);

  await new Promise<void>((resolve, reject) => {
    outStream.on("finish", resolve);
    outStream.on("error", reject);
    outStream.end();
  });
}