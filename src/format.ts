import type sodium from "libsodium-wrappers-sumo";

export const MAGIC = Buffer.from("TSAEAD01", "ascii"); // 8 bytes
export const CHUNK_SIZE = 64 * 1024; // 64 KiB plaintext chunks

export interface HeaderMeta {
  salt: Uint8Array;
  opsLimit: number;
  memLimit: number;
  streamHeader: Uint8Array;
}