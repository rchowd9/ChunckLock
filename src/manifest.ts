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