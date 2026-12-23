import sodium from "libsodium-wrappers-sumo";

export async function constantTimeEquals(
  a: Uint8Array,
  b: Uint8Array
): Promise<boolean> {
  await sodium.ready;
  if (a.length !== b.length) {
    return false;
  }
  return sodium.memcmp(a, b);
}

export async function computeMacHex(
  message: Uint8Array,
  keyHex: string
): Promise<string> {
  await sodium.ready;
  const key = new Uint8Array(Buffer.from(keyHex, "hex"));
  const mac = sodium.crypto_auth(message, key);
  sodium.memzero(key);
  return Buffer.from(mac).toString("hex");
}

export async function verifyMacHex(
  message: Uint8Array,
  macHex: string,
  keyHex: string
): Promise<boolean> {
  await sodium.ready;
  const mac = new Uint8Array(Buffer.from(macHex, "hex"));
  const key = new Uint8Array(Buffer.from(keyHex, "hex"));
  const ok = sodium.crypto_auth_verify(mac, message, key);
  sodium.memzero(key);
  return ok;
}