import fs from "node:fs";
import sodium from "libsodium-wrappers-sumo";

export interface ArtifactEntry {
  filename: string;
  sizeBytes: number;
  blake2bHex: string;
}