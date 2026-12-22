declare module "libsodium-wrappers-sumo" {
  export interface StateAddress {}

  export interface SignKeyPair {
    publicKey: Uint8Array;
    privateKey: Uint8Array;
  }

  export interface SecretStreamPushInit {
    state: StateAddress;
    header: Uint8Array;
  }

  export interface SecretStreamPullResult {
    message: Uint8Array;
    tag: number;
  }