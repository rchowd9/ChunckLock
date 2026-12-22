import fs from "node:fs";
import sodium from "libsodium-wrappers-sumo";
import { decodeHeader, MAGIC } from "./format.ts";

export interface HeaderSummary {
  magic: string;
  opsLimit: number;
  memLimitBytes: number;
  saltHex: string;
  streamHeaderHex: string;
}

export async function inspectFileHeader(inputPath: string): Promise<HeaderSummary> {
  await sodium.ready;

  const expectedLen =
    MAGIC.length +
    16 +
    sodium.crypto_pwhash_SALTBYTES +
    sodium.crypto_secretstream_xchacha20poly1305_HEADERBYTES;

  const handle = await fs.promises.open(inputPath, "r");
  try {
    const buf = Buffer.alloc(expectedLen);
    const { bytesRead } = await handle.read(buf, 0, expectedLen, 0);
    const { meta } = decodeHeader(buf.subarray(0, bytesRead), sodium);

    return {
      magic: MAGIC.toString("ascii"),
      opsLimit: meta.opsLimit,
      memLimitBytes: meta.memLimit,
      saltHex: Buffer.from(meta.salt).toString("hex"),
      streamHeaderHex: Buffer.from(meta.streamHeader).toString("hex"),
    };
  } finally {
    await handle.close();
  }
}