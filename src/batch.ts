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

    const results: BatchResult[] = [];
  let cursor = 0;

  const worker = async () => {
    while (cursor < files.length) {
      const name = files[cursor++];
      const src = path.join(params.inputDir, name);
      const dstName =
        params.mode === "encrypt" ? `${name}.enc` : name.replace(/\.enc$/, "");
      const dst = path.join(params.outputDir, dstName);

      try {
        if (params.mode === "encrypt") {
          await encryptFileStreaming(src, dst, params.passphrase, params.options);
        } else {
          await decryptFileStreaming(
            src,
            dst,
            params.passphrase,
            params.options?.keyfilePath
          );
        }
        results.push({ source: src, target: dst, ok: true });
      } catch (err) {
        results.push({
          source: src,
          target: dst,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  };

  await Promise.all(Array.from({ length: concurrency }, worker));
  return results;
}