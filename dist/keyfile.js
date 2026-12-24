import fs from "node:fs";
import sodium from "libsodium-wrappers-sumo";
export async function deriveStreamKey(params) {
    await sodium.ready;
    const keyLen = sodium.crypto_secretstream_xchacha20poly1305_KEYBYTES;
    const pwKey = sodium.crypto_pwhash(keyLen, params.passphrase, params.salt, params.opsLimit, params.memLimit, sodium.crypto_pwhash_ALG_ARGON2ID13);
    if (!params.keyfilePath) {
        return pwKey;
    }
    const keyfileBytes = await fs.promises.readFile(params.keyfilePath);
    const combined = new Uint8Array(pwKey.length + keyfileBytes.length);
    combined.set(pwKey, 0);
    combined.set(keyfileBytes, pwKey.length);
    const finalKey = sodium.crypto_generichash(keyLen, combined);
    sodium.memzero(pwKey);
    sodium.memzero(combined);
    return finalKey;
}
export async function createKeyfile(outputPath) {
    await sodium.ready;
    const bytes = sodium.randombytes_buf(32);
    await fs.promises.writeFile(outputPath, bytes, { mode: 0o600 });
    sodium.memzero(bytes);
}
