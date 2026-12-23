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

export function decodeHeader(
  buf: Buffer,
  sodiumRef: typeof sodium
): {
  meta: HeaderMeta;
  headerBytes: Buffer;
} {
  const saltLen = sodiumRef.crypto_pwhash_SALTBYTES;
  const streamHdrLen = sodiumRef.crypto_secretstream_xchacha20poly1305_HEADERBYTES;
  const totalLen = MAGIC.length + 16 + saltLen + streamHdrLen;

  if (buf.length < totalLen) {
    throw new Error("Truncated file header");
  }
  if (!buf.subarray(0, MAGIC.length).equals(MAGIC)) {
    throw new Error("Invalid magic header");
  }

  let offset = MAGIC.length;
  const opsLimit = Number(buf.readBigUInt64LE(offset));
  offset += 8;
  const memLimit = Number(buf.readBigUInt64LE(offset));
  offset += 8;

  const salt = new Uint8Array(buf.subarray(offset, offset + saltLen));
  offset += saltLen;

  const streamHeader = new Uint8Array(buf.subarray(offset, offset + streamHdrLen));
  offset += streamHdrLen;

  return {
    meta: { salt, opsLimit, memLimit, streamHeader },
    headerBytes: buf.subarray(0, totalLen),
  };
}