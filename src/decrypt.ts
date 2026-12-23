import fs from "node:fs";
import path from "node:path";
import sodium from "libsodium-wrappers-sumo";
import { buildAad, decodeHeader } from "./format.js";

export async function decryptFile(
  inputPath: string,
  outputPath: string,
  passphrase: string
): Promise<void> {
  await sodium.ready;

  const fileBuf = await fs.promises.readFile(inputPath);
  const { meta, headerBytes } = decodeHeader(fileBuf, sodium);

  const key = sodium.crypto_pwhash(
    sodium.crypto_secretstream_xchacha20poly1305_KEYBYTES,
    passphrase,
    meta.salt,
    meta.opsLimit,
    meta.memLimit,
    sodium.crypto_pwhash_ALG_ARGON2ID13
  );

  const state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(
    meta.streamHeader,
    key
  );
  const aad = buildAad(path.basename(outputPath));

  let offset = headerBytes.length;
  const plainChunks: Buffer[] = [];
  let sawFinal = false;

  while (offset < fileBuf.length) {
    if (offset + 4 > fileBuf.length) {
      throw new Error("Truncated frame length");
    }
    const frameLen = fileBuf.readUInt32BE(offset);
    offset += 4;

    if (offset + frameLen > fileBuf.length) {
      throw new Error("Truncated ciphertext frame");
    }
    const cipherFrame = new Uint8Array(fileBuf.subarray(offset, offset + frameLen));
    offset += frameLen;

    const pulled = sodium.crypto_secretstream_xchacha20poly1305_pull(
      state,
      cipherFrame,
      aad
    );
    if (!pulled) {
      sodium.memzero(key);
      throw new Error("Authentication failed: file tampered, reordered, or wrong passphrase");
    }

    plainChunks.push(Buffer.from(pulled.message));
    if (pulled.tag === sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
      sawFinal = true;
      break;
    }
  }

  sodium.memzero(key);

  if (!sawFinal || offset !== fileBuf.length) {
    throw new Error("Stream ended without TAG_FINAL or has trailing bytes");
  }

  await fs.promises.writeFile(outputPath, Buffer.concat(plainChunks));
}