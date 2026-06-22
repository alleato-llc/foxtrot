// Small byte helpers for the demo UI. The demo speaks hex (keys, nonces, tags)
// and UTF-8 (the message), so it needs to convert both ways. These mirror the
// conversions in the ports' `bytes` modules but are self-contained: the site has
// no dependency on the sibling `ts/` package.

export function hexToBytes(s: string): Uint8Array {
  const clean = s.trim().replace(/\s+/g, "");
  if (clean.length % 2 !== 0) throw new Error("hex must have an even number of digits");
  if (!/^[0-9a-fA-F]*$/.test(clean)) throw new Error("hex contains a non-hex character");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
  return s;
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function fromUtf8(b: Uint8Array): string {
  return new TextDecoder().decode(b);
}

export function toBase64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

/** A fixed sample key/nonce for the demo defaults, so the page is usable on load
 *  without the visitor having to type 64 hex digits. Not secret, obviously. */
export function sampleHex(n: number): string {
  let s = "";
  for (let i = 0; i < n; i++) s += (i % 256).toString(16).padStart(2, "0");
  return s;
}
