import fs from "node:fs";
import sodium from "libsodium-wrappers-sumo";
import { decodeHeader, MAGIC } from "./format.js";

export interface HeaderSummary {
  magic: string;
  opsLimit: number;
  memLimitBytes: number;
  saltHex: string;
  streamHeaderHex: string;
}

export async function inspectFileHeader(inputPath: string): Promise<HeaderSummary> {
  await sodium.ready;