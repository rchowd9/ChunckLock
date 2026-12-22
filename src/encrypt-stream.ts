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