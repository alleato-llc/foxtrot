// @ts-check
import { defineConfig } from "astro/config";
import preact from "@astrojs/preact";

// The in-browser demo runs the reference Rust cipher compiled to WebAssembly,
// vendored in `src/wasm/` (committed, so the site builds with no Rust toolchain)
// and regenerated with `npm run build:wasm`. There is no dependency on the sibling
// `ts/` package: the whole AEAD lives in the WASM core, and the demo calls it
// directly. Astro/Vite resolve the `?url` import of the .wasm asset out of the box.
export default defineConfig({
  integrations: [preact()],
  // Emit flat files (about.html, not about/index.html) so extensionless URLs
  // resolve cleanly on static hosts that append `.html`.
  build: { format: "file" },
});
