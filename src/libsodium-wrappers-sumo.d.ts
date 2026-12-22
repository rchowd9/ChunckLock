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

  export interface GenericHashState {}

  export const ready: Promise<void>;

  export const crypto_pwhash_SALTBYTES: number;
  export const crypto_pwhash_OPSLIMIT_INTERACTIVE: number;
  export const crypto_pwhash_MEMLIMIT_INTERACTIVE: number;
  export const crypto_pwhash_ALG_ARGON2ID13: number;

  export const crypto_secretstream_xchacha20poly1305_KEYBYTES: number;
  export const crypto_secretstream_xchacha20poly1305_HEADERBYTES: number;
  export const crypto_secretstream_xchacha20poly1305_TAG_MESSAGE: number;
  export const crypto_secretstream_xchacha20poly1305_TAG_FINAL: number;

  export const crypto_generichash_BYTES: number;

  export function randombytes_buf(length: number): Uint8Array;
  export function memzero(buf: Uint8Array): void;
  export function memcmp(a: Uint8Array, b: Uint8Array): boolean;

  export function crypto_pwhash(
    outLen: number,
    passwd: string | Uint8Array,
    salt: Uint8Array,
    opsLimit: number,
    memLimit: number,
    alg: number
  ): Uint8Array;

  export function crypto_secretstream_xchacha20poly1305_init_push(
    key: Uint8Array
  ): SecretStreamPushInit;

  export function crypto_secretstream_xchacha20poly1305_push(
    state: StateAddress,
    message: Uint8Array,
    additionalData: Uint8Array | null,
    tag: number
  ): Uint8Array;

  export function crypto_secretstream_xchacha20poly1305_init_pull(
    header: Uint8Array,
    key: Uint8Array
  ): StateAddress;

  export function crypto_secretstream_xchacha20poly1305_pull(
    state: StateAddress,
    cipher: Uint8Array,
    additionalData: Uint8Array | null
  ): SecretStreamPullResult | false;

  export function crypto_generichash(
    outLen: number,
    message: Uint8Array,
    key?: Uint8Array
  ): Uint8Array;

  export function crypto_generichash_init(
    key: Uint8Array | null,
    outLen: number
  ): GenericHashState;

  export function crypto_generichash_update(
    state: GenericHashState,
    message: Uint8Array
  ): void;

  export function crypto_generichash_final(
    state: GenericHashState,
    outLen: number
  ): Uint8Array;

  export function crypto_sign_keypair(): SignKeyPair;
  export function crypto_sign_detached(
    message: Uint8Array,
    secretKey: Uint8Array
  ): Uint8Array;
  export function crypto_sign_verify_detached(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array
  ): boolean;

  export function crypto_auth(message: Uint8Array, key: Uint8Array): Uint8Array;
  export function crypto_auth_verify(
    mac: Uint8Array,
    message: Uint8Array,
    key: Uint8Array
  ): boolean;

  const sodium: {
    ready: Promise<void>;
    crypto_pwhash_SALTBYTES: number;
    crypto_pwhash_OPSLIMIT_INTERACTIVE: number;
    crypto_pwhash_MEMLIMIT_INTERACTIVE: number;
    crypto_pwhash_ALG_ARGON2ID13: number;
    crypto_secretstream_xchacha20poly1305_KEYBYTES: number;
    crypto_secretstream_xchacha20poly1305_HEADERBYTES: number;
    crypto_secretstream_xchacha20poly1305_TAG_MESSAGE: number;
    crypto_secretstream_xchacha20poly1305_TAG_FINAL: number;
    crypto_generichash_BYTES: number;
    randombytes_buf: typeof randombytes_buf;
    memzero: typeof memzero;
    memcmp: typeof memcmp;
    crypto_pwhash: typeof crypto_pwhash;
    crypto_secretstream_xchacha20poly1305_init_push: typeof crypto_secretstream_xchacha20poly1305_init_push;
    crypto_secretstream_xchacha20poly1305_push: typeof crypto_secretstream_xchacha20poly1305_push;
    crypto_secretstream_xchacha20poly1305_init_pull: typeof crypto_secretstream_xchacha20poly1305_init_pull;
    crypto_secretstream_xchacha20poly1305_pull: typeof crypto_secretstream_xchacha20poly1305_pull;
    crypto_generichash: typeof crypto_generichash;
    crypto_generichash_init: typeof crypto_generichash_init;
    crypto_generichash_update: typeof crypto_generichash_update;
    crypto_generichash_final: typeof crypto_generichash_final;
    crypto_sign_keypair: typeof crypto_sign_keypair;
    crypto_sign_detached: typeof crypto_sign_detached;
    crypto_sign_verify_detached: typeof crypto_sign_verify_detached;
    crypto_auth: typeof crypto_auth;
    crypto_auth_verify: typeof crypto_auth_verify;
  };

  export default sodium;
}