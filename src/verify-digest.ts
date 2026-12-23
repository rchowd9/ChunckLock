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