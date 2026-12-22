import fs from "node:fs";
import sodium from "libsodium-wrappers-sumo";

export interface ArtifactEntry {
  filename: string;
  sizeBytes: number;
  blake2bHex: string;
}

export interface SignedManifest {
  version: 1;
  createdAt: string;
  publicKeyHex: string;
  entries: ArtifactEntry[];
  signatureHex: string;
}

export async function generateSigningKeypair(): Promise<{
  publicKeyHex: string;
  secretKeyHex: string;
}> {
  await sodium.ready;
  const kp = sodium.crypto_sign_keypair();
  return {
    publicKeyHex: Buffer.from(kp.publicKey).toString("hex"),
    secretKeyHex: Buffer.from(kp.privateKey).toString("hex"),
  };
}

export async function hashFileBlake2b(filePath: string): Promise<{
  sizeBytes: number;
  blake2bHex: string;
}> {
  await sodium.ready;
  const state = sodium.crypto_generichash_init(null, sodium.crypto_generichash_BYTES);
  const stream = fs.createReadStream(filePath, { highWaterMark: 256 * 1024 });
  let sizeBytes = 0;

  for await (const chunk of stream) {
    const buf = chunk as Buffer;
    sizeBytes += buf.length;
    sodium.crypto_generichash_update(state, new Uint8Array(buf));
  }

  const digest = sodium.crypto_generichash_final(state, sodium.crypto_generichash_BYTES);
  return {
    sizeBytes,
    blake2bHex: Buffer.from(digest).toString("hex"),
  };
}

function canonicalPayload(entries: ArtifactEntry[], createdAt: string): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({ version: 1, createdAt, entries }));
}

export async function createSignedManifest(
  files: Array<{ label: string; path: string }>,
  publicKeyHex: string,
  secretKeyHex: string
): Promise<SignedManifest> {
  await sodium.ready;

  const entries: ArtifactEntry[] = [];
  for (const f of files) {
    const { sizeBytes, blake2bHex } = await hashFileBlake2b(f.path);
    entries.push({ filename: f.label, sizeBytes, blake2bHex });
  }

  const createdAt = new Date().toISOString();
  const payload = canonicalPayload(entries, createdAt);
  const secretKey = new Uint8Array(Buffer.from(secretKeyHex, "hex"));
  const sig = sodium.crypto_sign_detached(payload, secretKey);
  sodium.memzero(secretKey);

  return {
    version: 1,
    createdAt,
    publicKeyHex,
    entries,
    signatureHex: Buffer.from(sig).toString("hex"),
  };
}

export async function verifySignedManifest(manifest: SignedManifest): Promise<boolean> {
  await sodium.ready;
  const payload = canonicalPayload(manifest.entries, manifest.createdAt);
  const sig = new Uint8Array(Buffer.from(manifest.signatureHex, "hex"));
  const pub = new Uint8Array(Buffer.from(manifest.publicKeyHex, "hex"));
  return sodium.crypto_sign_verify_detached(sig, payload, pub);
}