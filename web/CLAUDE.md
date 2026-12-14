# CLAUDE.md

This is the `web/` part of the foxtrot repo: the marketing landing page. The
primitives it advertises live in `../rust/`, `../go/`, and `../ts/` (see the
top-level [CLAUDE.md](../CLAUDE.md)).

## What this is

A static [Astro](https://astro.build/) 5 site with the `@astrojs/preact`
integration and TypeScript, deliberately mirroring the sibling `dorado` project's
site setup (same stack, same theme-toggle pattern) so the two stay consistent.

- `astro.config.mjs` sets `build: { format: "file" }` so routes emit flat
  `name.html` files for static hosts.
- `src/layouts/Layout.astro` is the shared shell. An inline script resolves the
  theme before first paint: a stored choice (`localStorage["foxtrot-theme"]`) wins,
  otherwise it follows the system and keeps following it until the user picks.
- `src/components/ThemeToggle.tsx` is a Preact island (`client:load`) that flips
  and persists the theme.
- `src/styles/global.css` is the design system: two themes via the `data-theme`
  attribute on `:root`, with CSS custom properties. The palette nods to the fox:
  warm paper and rust-orange in light, deep ink and a brighter orange in dark,
  with a pine-teal second accent for badges and numbers.
- `src/pages/` holds one file per route. `public/` is served as-is.
- `src/components/Demo.tsx` (AEAD encrypt/decrypt) and `src/components/SignetDemo.tsx`
  (Poly1305 MAC) are the in-browser demos, both `client:only="preact"` islands.
  They run the reference Rust implementation compiled to WebAssembly, loaded via
  `src/lib/backend.ts`. The WASM build is vendored in `src/wasm/` (committed, so the
  site builds with no Rust toolchain) and regenerated with `npm run build:wasm`,
  which builds `../rust/wasm` and copies the artifacts in. Unlike dorado, the demo
  does NOT depend on the sibling `ts/` package: the whole AEAD is in the WASM core,
  and the demo calls `seal` / `open` / `poly1305_mac` directly. Do not reimplement
  cipher logic here; it lives in `../rust`. When the cipher or the output framing
  changes, rebuild `src/wasm/` or the demo drifts from the CLIs. The script
  remaps the home directory and the repo root in panic locations
  (`--remap-path-prefix`), so the published WASM names no one's machine; check
  `strings src/wasm/foxtrot_wasm_bg.wasm | grep /Users` is empty before committing.

## Conventions

- No em dashes anywhere.
- The copy is persuasive but truthful. foxtrot is educational and unaudited, so do
  not claim it is secure, production-ready, or guaranteed constant-time, and do not
  invent benchmarks or statistics. The reduced-round variants (ChaCha8 / ChaCha12)
  are nonstandard with no official vectors; do not present them as standard. This
  mirrors the top-level honesty rule.
- Keep the stack minimal: Astro + Preact + TypeScript. Do not add a UI framework
  or dependencies without asking first.
- `REPO` in `src/pages/index.astro` is the single source for the repository URL;
  update it there.

## Verify

```
npm install
npm run build
```

A successful `npm run build` (static output in `dist/`) is the check.
