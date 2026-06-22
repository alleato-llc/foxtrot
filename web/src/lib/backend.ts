// The browser backend for the demos. It loads the vendored WASM build of the
// reference Rust implementation (src/wasm/, built by `npm run build:wasm`) and
// exposes the FXS1 streaming AEAD (fxs1_seal/fxs1_open, the exact file format the
// CLIs read) and the Poly1305 one-time MAC. Running the cipher in WASM linear
// memory keeps the demo byte-for-byte identical to the CLIs, so a file made here
// decrypts with `foxtrot decrypt` and vice versa.

import init, { fxs1_seal, fxs1_open, poly1305_mac } from "../wasm/foxtrot_wasm.js";
import wasmUrl from "../wasm/foxtrot_wasm_bg.wasm?url";

// Variant indices, matching the order of the Rust `Variant` enum (and the
// `variant_from` map in the WASM bindings). Keep these in sync with that order.
export const VARIANTS = [
  { id: 0, name: "ChaCha8-Poly1305", cli: "chacha8", nonceLen: 12 },
  { id: 1, name: "ChaCha12-Poly1305", cli: "chacha12", nonceLen: 12 },
  { id: 2, name: "ChaCha20-Poly1305", cli: "chacha20", nonceLen: 12 },
  { id: 3, name: "XChaCha20-Poly1305", cli: "xchacha20", nonceLen: 24 },
] as const;

let ready: Promise<void> | undefined;

/** Instantiate the WASM module once. Must resolve before using the backend. */
export function ensureWasm(): Promise<void> {
  if (!ready) ready = init(wasmUrl).then(() => undefined);
  return ready;
}

/** Seal: returns a complete FXS1 file (header + chunked segments), the CLI format. */
export function aeadSeal(
  variant: number,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  return fxs1_seal(variant, key, nonce, aad, plaintext);
}

/** Open: input is a complete FXS1 file. Throws on auth failure or a malformed stream. */
export function aeadOpen(
  variant: number,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  file: Uint8Array,
): Uint8Array {
  return fxs1_open(variant, key, nonce, aad, file);
}

/** Poly1305 one-time MAC: returns the 16-byte tag. */
export function mac(key: Uint8Array, msg: Uint8Array): Uint8Array {
  return poly1305_mac(key, msg);
}
