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