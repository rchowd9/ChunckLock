import type sodium from "libsodium-wrappers-sumo";

export const MAGIC = Buffer.from("TSAEAD01", "ascii"); // 8 bytes
export const CHUNK_SIZE = 64 * 1024; // 64 KiB plaintext chunks

export interface HeaderMeta {
  salt: Uint8Array;
  opsLimit: number;
  memLimit: number;
  streamHeader: Uint8Array;
}

export function buildAad(filename: string): Uint8Array {
  return new TextEncoder().encode(`ts-stream-crypt:v1:${filename}`);
}

export function encodeHeader(meta: HeaderMeta): Buffer {
  const opsBuf = Buffer.alloc(8);
  opsBuf.writeBigUInt64LE(BigInt(meta.opsLimit), 0);

  const memBuf = Buffer.alloc(8);
  memBuf.writeBigUInt64LE(BigInt(meta.memLimit), 0);

  return Buffer.concat([
    MAGIC,
    opsBuf,
    memBuf,
    Buffer.from(meta.salt),
    Buffer.from(meta.streamHeader),
  ]);
}