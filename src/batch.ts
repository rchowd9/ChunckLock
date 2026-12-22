import fs from "node:fs";
import path from "node:path";
import { encryptFileStreaming, type EncryptStreamOptions } from "./encrypt-stream.js";
import { decryptFileStreaming } from "./decrypt-stream.js";

export interface BatchResult {
  source: string;
  target: string;
  ok: boolean;
  error?: string;
}

export async function runBatch(params: {
  mode: "encrypt" | "decrypt";
  inputDir: string;
  outputDir: string;
  passphrase: string;
  concurrency?: number;
  options?: EncryptStreamOptions;
}): Promise<BatchResult[]> {
  const concurrency = Math.max(1, params.concurrency ?? 4);
  await fs.promises.mkdir(params.outputDir, { recursive: true });

  const entries = await fs.promises.readdir(params.inputDir, { withFileTypes: true });
  const files = entries
    .filter((e) => e.isFile())
    .map((e) => e.name)
    .filter((name) =>
      params.mode === "decrypt" ? name.endsWith(".enc") : !name.endsWith(".enc")
    );