# foxtrot web

The landing page that advertises foxtrot. A static [Astro](https://astro.build/)
site with a Preact theme toggle, mirroring the setup of the sibling `dorado`
project's site. It also hosts an in-browser encrypt/decrypt and MAC demo.

## Develop

```
npm install
npm run dev      # local dev server
npm run build    # static output to dist/
npm run preview  # serve the built dist/
```

## The in-browser demo

`src/components/Demo.tsx` seals a message under a variant, key, and nonce and
opens it back; `src/components/SignetDemo.tsx` computes the Poly1305 one-time MAC.
Both run entirely client-side over the reference Rust implementation compiled to
WebAssembly. The WASM build is vendored in `src/wasm/` so the site builds without a
Rust toolchain (CI and static hosts need no `wasm-pack`). Regenerate it after
changing the cipher:

```
npm run build:wasm   # needs wasm-pack + the Rust toolchain; rebuilds src/wasm/
```

The sealed bytes the demo produces are ciphertext followed by the 16-byte tag,
byte-for-byte the framing the CLIs read, so a message encrypted in the browser
decrypts with `foxtrot decrypt` and vice versa. The reduced-round variants
(ChaCha8 / ChaCha12) are nonstandard; the demo is an illustration, not a secure
tool.

## Layout

- `src/pages/` — one `.astro` file per route (`index.astro` is the home page).
- `src/layouts/Layout.astro` — the shared shell (head, header, footer, theme
  bootstrap).
- `src/components/` — Preact/Astro components (the theme toggle and the two demos).
- `src/lib/backend.ts` — loads the WASM module and exposes seal / open / mac.
- `src/lib/bytes.ts` — hex/UTF-8/base64 helpers for the demo UI.
- `src/wasm/` — the vendored browser build of the reference Rust cipher
  (regenerate with `npm run build:wasm`).
- `src/styles/global.css` — the two-theme design system (light / dark via the
  `data-theme` attribute).
- `public/` — static assets served as-is (favicon).

The copy is kept truthful: foxtrot is educational and unaudited, so the site makes
no security or production-readiness claims and uses no invented benchmarks. Update
the `REPO` constant in `src/pages/index.astro` once the repository URL is final.
