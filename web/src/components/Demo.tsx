// The in-browser AEAD demo: seal a message under a variant, key, nonce, and
// optional associated data, then open it back, entirely client-side over the WASM
// build of the reference Rust cipher. The output is a complete FXS1 file (the
// chunked streaming format the CLIs read), so this output decrypts with
// `foxtrot decrypt` in any port and vice versa.

import { useEffect, useState } from "preact/hooks";
import { hexToBytes, utf8, fromUtf8, toBase64, sampleHex } from "../lib/bytes";
import { VARIANTS, aeadSeal, aeadOpen, ensureWasm } from "../lib/backend";

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export default function Demo() {
  const [ready, setReady] = useState(false);
  const [variantId, setVariantId] = useState(2); // ChaCha20-Poly1305
  const [message, setMessage] = useState("ChaCha-Poly1305, from scratch, in your browser.");
  const [keyHex, setKeyHex] = useState(sampleHex(32));
  const [nonceHex, setNonceHex] = useState(sampleHex(12));
  const [aadHex, setAadHex] = useState("");
  const [tamper, setTamper] = useState(false);

  const [sealed, setSealed] = useState<Uint8Array | null>(null);
  const [recovered, setRecovered] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const variant = VARIANTS[variantId];

  useEffect(() => {
    ensureWasm().then(
      () => setReady(true),
      (e) => setError(`failed to load the WASM cipher: ${errMsg(e)}`),
    );
  }, []);

  // When the variant changes, resize the sample nonce to the variant's length
  // (12 bytes, or 24 for XChaCha20) so the field stays valid by default.
  function onVariant(id: number) {
    setVariantId(id);
    setNonceHex(sampleHex(VARIANTS[id].nonceLen));
    setSealed(null);
    setRecovered("");
    setError("");
  }

  function onSeal() {
    setBusy(true);
    setError("");
    setRecovered("");
    setSealed(null);
    try {
      const out = aeadSeal(variant.id, hexToBytes(keyHex), hexToBytes(nonceHex), hexToBytes(aadHex), utf8(message));
      setSealed(out);
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  function onOpen() {
    if (!sealed) return;
    setBusy(true);
    setError("");
    setRecovered("");
    try {
      const data = sealed.slice();
      if (tamper && data.length > 9) {
        // Flip one byte of the first chunk's ciphertext (past the 9-byte FXS1
        // header) so the chunk's tag check rejects it.
        data[9] ^= 0x01;
      }
      const pt = aeadOpen(variant.id, hexToBytes(keyHex), hexToBytes(nonceHex), hexToBytes(aadHex), data);
      setRecovered(fromUtf8(pt));
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  const nonceChars = variant.nonceLen * 2;
  const nonceOk = nonceHex.replace(/\s+/g, "").length === nonceChars;
  const keyOk = keyHex.replace(/\s+/g, "").length === 64;

  return (
    <div class="demo">
      <div class="demo-controls">
        <label class="demo-field demo-wide">
          <span>Message</span>
          <textarea rows={3} value={message} onInput={(e) => setMessage(e.currentTarget.value)} />
        </label>
        <label class="demo-field">
          <span>Variant</span>
          <select value={String(variantId)} onChange={(e) => onVariant(Number(e.currentTarget.value))}>
            {VARIANTS.map((v) => (
              <option value={String(v.id)}>{v.name}</option>
            ))}
          </select>
        </label>
        <label class="demo-field">
          <span>Nonce — hex, {variant.nonceLen} bytes</span>
          <input
            class={nonceOk ? "mono" : "mono invalid"}
            value={nonceHex}
            onInput={(e) => setNonceHex(e.currentTarget.value)}
          />
        </label>
        <label class="demo-field demo-wide">
          <span>Key — hex, 32 bytes</span>
          <input
            class={keyOk ? "mono" : "mono invalid"}
            value={keyHex}
            onInput={(e) => setKeyHex(e.currentTarget.value)}
          />
        </label>
        <label class="demo-field demo-wide">
          <span>Associated data — hex, optional</span>
          <input class="mono" value={aadHex} placeholder="(none)" onInput={(e) => setAadHex(e.currentTarget.value)} />
        </label>
      </div>

      <div class="demo-actions">
        <button class="btn primary" disabled={!ready || busy} onClick={onSeal}>
          {ready ? "Encrypt" : "Loading cipher..."}
        </button>
        <button class="btn ghost" disabled={!ready || busy || !sealed} onClick={onOpen}>
          Decrypt
        </button>
        <label class="demo-check">
          <input type="checkbox" checked={tamper} onChange={(e) => setTamper(e.currentTarget.checked)} />
          <span>tamper before decrypt</span>
        </label>
      </div>

      {sealed && (
        <div class="demo-out">
          <div class="demo-meta">
            <span>
              <b>{sealed.length}</b> bytes
            </span>
            <span>{variant.name}</span>
            <span>FXS1 stream</span>
            <span>9-byte header + chunks</span>
          </div>
          <code class="demo-b64 mono">{toBase64(sealed)}</code>
        </div>
      )}

      {recovered && (
        <div class="demo-result demo-ok">
          <b>Decrypted:</b> {recovered}
        </div>
      )}
      {error && (
        <div class="demo-result demo-err">
          <b>Rejected:</b> {error}
        </div>
      )}

      <p class="demo-note">
        Runs entirely in your browser, over the reference Rust cipher compiled to WebAssembly. The output is a complete
        FXS1 file (a 9-byte header then chunked, individually authenticated segments), the same streaming format the CLIs
        read, so it decrypts with <code>foxtrot decrypt</code>. The reduced-round variants (ChaCha8 / ChaCha12) are
        nonstandard and have no official test vectors; <strong>this is a demo, not a secure tool</strong>.
      </p>
    </div>
  );
}
