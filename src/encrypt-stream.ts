import fs from "node:fs";
import path from "node:path";
import sodium from "libsodium-wrappers-sumo";
import { buildAad, CHUNK_SIZE, encodeHeader } from "./format.js";
import { deriveStreamKey } from "./keyfile.js";

export interface EncryptStreamOptions {
  keyfilePath?: string;
  opsLimit?: number;
  memLimit?: number;
}

export async function encryptFileStreaming(
  inputPath: string,
  outputPath: string,
  passphrase: string,
  options: EncryptStreamOptions = {}
): Promise<void> {
  await sodium.ready;

  const salt = sodium.randombytes_buf(sodium.crypto_pwhash_SALTBYTES);
  const opsLimit = options.opsLimit ?? sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE;
  const memLimit = options.memLimit ?? sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE;