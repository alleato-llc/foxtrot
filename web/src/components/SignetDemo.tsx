// The in-browser MAC demo (the signet tool, client-side). It computes the
// Poly1305 one-time MAC of the typed message under a 32-byte key, over the WASM
// build of the reference Rust implementation. The tag is byte-for-byte what
// `signet` prints for the same key and input.

import { useEffect, useState } from "preact/hooks";
import { hexToBytes, utf8, bytesToHex, sampleHex } from "../lib/bytes";
import { mac, ensureWasm } from "../lib/backend";

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export default function SignetDemo() {
  const [ready, setReady] = useState(false);
  const [message, setMessage] = useState("One key, one message.");
  const [keyHex, setKeyHex] = useState(sampleHex(32));
  const [tag, setTag] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    ensureWasm().then(
      () => setReady(true),
      (e) => setError(`failed to load the WASM cipher: ${errMsg(e)}`),
    );
  }, []);

  // Compute live: Poly1305 is fast, so recompute on every change once ready.
  useEffect(() => {
    if (!ready) return;
    try {
      setTag(bytesToHex(mac(hexToBytes(keyHex), utf8(message))));
      setError("");
    } catch (e) {
      setError(errMsg(e));
      setTag("");
    }
  }, [ready, message, keyHex]);

  const keyOk = keyHex.replace(/\s+/g, "").length === 64;

  return (
    <div class="demo">
      <div class="demo-controls">
        <label class="demo-field demo-wide">
          <span>Message</span>
          <textarea rows={2} value={message} onInput={(e) => setMessage(e.currentTarget.value)} />
        </label>
        <label class="demo-field demo-wide">
          <span>Key — hex, 32 bytes</span>
          <input
            class={keyOk ? "mono" : "mono invalid"}
            value={keyHex}
            onInput={(e) => setKeyHex(e.currentTarget.value)}
          />
        </label>
      </div>

      {tag && (
        <div class="demo-out">
          <div class="demo-meta">
            <span>Poly1305</span>
            <span>
              <b>16</b>-byte tag
            </span>
          </div>
          <code class="demo-b64 mono">{tag}</code>
        </div>
      )}

      {!ready && !error && <p class="demo-note">Loading cipher...</p>}
      {error && (
        <div class="demo-result demo-err">
          <b>Error:</b> {error}
        </div>
      )}

      <p class="demo-note">
        Updates as you type. This is the same tag <code>signet --key {"<hex>"}</code> prints for the same input.
        Poly1305 is a <strong>one-time MAC</strong>: a key may authenticate exactly one message, and reusing a key
        across two messages is a complete break.
      </p>
    </div>
  );
}
