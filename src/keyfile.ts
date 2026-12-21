import fs from "node:fs";
import sodium from "libsodium-wrappers-sumo";

export async function deriveStreamKey(params: {
  passphrase: string;
  salt: Uint8Array;
  opsLimit: number;
  memLimit: number;
  keyfilePath?: string;
}): Promise<Uint8Array> {
  await sodium.ready;

  const keyLen = sodium.crypto_secretstream_xchacha20poly1305_KEYBYTES;
  const pwKey = sodium.crypto_pwhash(
    keyLen,
    params.passphrase,
    params.salt,
    params.opsLimit,
    params.memLimit,
    sodium.crypto_pwhash_ALG_ARGON2ID13
  );

  if (!params.keyfilePath) {
    return pwKey;
  }