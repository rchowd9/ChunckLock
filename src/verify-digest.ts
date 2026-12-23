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