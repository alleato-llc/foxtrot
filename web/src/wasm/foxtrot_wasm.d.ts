/* tslint:disable */
/* eslint-disable */

/**
 * FXS1 open: input is a complete FXS1 file. Returns the plaintext, or an error if
 * any chunk fails authentication or the stream is malformed/truncated.
 */
export function fxs1_open(variant: number, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, file: Uint8Array): Uint8Array;

/**
 * FXS1 seal: returns a complete FXS1 file (header + chunked segments), exactly what
 * `foxtrot encrypt` writes, so this output decrypts with `foxtrot decrypt` in any
 * port. This is the format the CLIs use.
 */
export function fxs1_seal(variant: number, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array;

/**
 * Open: input is ciphertext followed by the 16-byte tag. Returns the plaintext,
 * or an error if authentication fails.
 */
export function open(variant: number, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Uint8Array;

/**
 * Poly1305 one-time MAC: the `signet` tool, in the browser. Returns the 16-byte
 * tag. Poly1305 is a one-time MAC: each key authenticates exactly one message.
 */
export function poly1305_mac(key: Uint8Array, msg: Uint8Array): Uint8Array;

/**
 * Seal: returns the ciphertext followed by the 16-byte Poly1305 tag, the same
 * framing the CLIs write, so this output decrypts with `foxtrot decrypt`.
 */
export function seal(variant: number, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly fxs1_open: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly fxs1_seal: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly open: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly poly1305_mac: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly seal: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
