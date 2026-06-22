#!/usr/bin/env bash
# Cross-port CLI integration test for foxtrot.
#
# Builds every port's `foxtrot` and `signet` CLIs and checks the cross-port
# contract end to end: a message encrypted by ANY port's CLI decrypts with EVERY
# port's CLI (for all four variants), and every port's `signet` produces the same
# Poly1305 tag. This is the executable form of the "byte-identical, cross-decrypts"
# guarantee the docs describe.
#
# Usage:
#   scripts/crosstest.sh                # all ports
#   PORTS="rust go c" scripts/crosstest.sh   # a subset (skip slow/unavailable ones)
#
# Requirements (only for the ports you run): rust+cargo, go, node+npm (ts), cc (c),
# python3 (python), zig, java+gradle (java), cmake+clang++ (cpp), ghc+cabal (haskell).
# Missing toolchains for a requested port are a failure; subset with PORTS=... to skip.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORTS="${PORTS:-rust go ts c python zig java cpp haskell}"

# Resolved at build time for the ports that need it.
HS_DIR="$ROOT/haskell"

KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
N12=000000000000000000000000
N24=000000000000000000000000000000000000000000000000
AAD=f0f1f2f3
MSG='foxtrot cross-port vector'
# The canonical signet tag for KEY over MSG (from the Rust reference).
SIGNET_FIXTURE=83cd6bfd223adbc282d0066c8cc53223

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
printf '%s' "$MSG" > "$WORK/msg"

pass=0
fail=0
note() { printf '%s\n' "$*"; }
ok()   { pass=$((pass + 1)); }
bad()  { fail=$((fail + 1)); printf '  FAIL: %s\n' "$*"; }

has() { case " $PORTS " in *" $1 "*) return 0;; *) return 1;; esac; }

# --- build / locate each requested port's CLIs ---

build() {
  note "Building ports: $PORTS"
  if has rust; then
    ( cd "$ROOT/rust" && cargo build --release --quiet ) || { echo "rust build failed"; exit 2; }
  fi
  if has go; then
    ( cd "$ROOT/go" && go build -o "$WORK/go_foxtrot" ./cmd/foxtrot && go build -o "$WORK/go_signet" ./cmd/signet ) \
      || { echo "go build failed"; exit 2; }
  fi
  if has c; then
    ( cd "$ROOT/c" && make --quiet foxtrot signet >/dev/null ) || { echo "c build failed"; exit 2; }
  fi
  if has zig; then
    ( cd "$ROOT/zig" && zig build ) || { echo "zig build failed"; exit 2; }
  fi
  if has ts; then
    [ -d "$ROOT/ts/node_modules" ] || ( cd "$ROOT/ts" && npm install --silent ) || { echo "ts npm install failed"; exit 2; }
  fi
  if has java; then
    ( cd "$ROOT/java" && gradle --quiet build ) || { echo "java build failed"; exit 2; }
  fi
  if has cpp; then
    cmake -S "$ROOT/cpp" -B "$ROOT/cpp/build" -DCMAKE_CXX_COMPILER="$(command -v clang++)" >/dev/null \
      && cmake --build "$ROOT/cpp/build" >/dev/null || { echo "cpp build failed"; exit 2; }
  fi
  if has haskell; then
    ( cd "$HS_DIR" && cabal build all ) >/dev/null 2>&1 || { echo "haskell build failed"; exit 2; }
    HS_FOXTROT="$(cd "$HS_DIR" && cabal list-bin foxtrot 2>/dev/null)"
    HS_SIGNET="$(cd "$HS_DIR" && cabal list-bin signet 2>/dev/null)"
  fi
  # python needs no build.
}

# run_tool <foxtrot|signet> <port> <args...>  -> CLI invocation for that port
run_tool() {
  local tool="$1" port="$2"; shift 2
  case "$port" in
    rust)   "$ROOT/rust/target/release/$tool" "$@" ;;
    go)     "$WORK/go_$tool" "$@" ;;
    c)      "$ROOT/c/$tool" "$@" ;;
    zig)    "$ROOT/zig/zig-out/bin/$tool" "$@" ;;
    python) PYTHONPATH="$ROOT/python/src" python3 -m "foxtrot.cli.$tool" "$@" ;;
    ts)     ( cd "$ROOT/ts" && npx --no-install tsx "src/cli/$tool.ts" "$@" ) ;;
    java)   java -jar "$ROOT/java/build/libs/$tool.jar" "$@" ;;
    cpp)    "$ROOT/cpp/build/$tool" "$@" ;;
    haskell) if [ "$tool" = foxtrot ]; then "$HS_FOXTROT" "$@"; else "$HS_SIGNET" "$@"; fi ;;
    *) echo "unknown port $port" >&2; return 2 ;;
  esac
}

build

# --- AEAD matrix: every port encrypts each variant; every port decrypts each blob ---

note ""
note "AEAD cross-decrypt matrix (encrypt x decrypt x variant):"
for variant in chacha8 chacha12 chacha20 xchacha20; do
  if [ "$variant" = xchacha20 ]; then nonce="$N24"; else nonce="$N12"; fi
  for enc in $PORTS; do
    blob="$WORK/ct.$variant.$enc"
    if ! run_tool foxtrot "$enc" encrypt --key "$KEY" --nonce "$nonce" --variant "$variant" --aad "$AAD" --in "$WORK/msg" > "$blob" 2>"$WORK/err"; then
      bad "$variant: $enc encrypt failed: $(cat "$WORK/err")"
      continue
    fi
  done
  for enc in $PORTS; do
    blob="$WORK/ct.$variant.$enc"
    [ -s "$blob" ] || continue
    for dec in $PORTS; do
      if out="$(run_tool foxtrot "$dec" decrypt --key "$KEY" --nonce "$nonce" --variant "$variant" --aad "$AAD" --in "$blob" 2>"$WORK/err")" \
         && [ "$out" = "$MSG" ]; then
        ok
      else
        bad "$variant: $enc encrypt -> $dec decrypt (got '${out:-}' / $(cat "$WORK/err"))"
      fi
    done
  done
  note "  $variant: done"
done

# --- a tampered byte must be rejected by every port (use the rust chacha20 blob) ---
note ""
note "Tamper rejection:"
tampered="$WORK/tampered"
cp "$WORK/ct.chacha20.${PORTS%% *}" "$tampered" 2>/dev/null || cp "$WORK"/ct.chacha20.* "$tampered"
# flip the first byte
printf '%b' "$(printf '\\x%02x' $(( $(od -An -tu1 -N1 "$tampered") ^ 1 )))" | dd of="$tampered" bs=1 count=1 conv=notrunc 2>/dev/null
for dec in $PORTS; do
  if run_tool foxtrot "$dec" decrypt --key "$KEY" --nonce "$N12" --variant chacha20 --aad "$AAD" --in "$tampered" >/dev/null 2>&1; then
    bad "tamper: $dec accepted a flipped ciphertext byte"
  else
    ok
  fi
done
note "  done"

# --- signet: every port agrees on the tag, and matches the committed fixture ---
note ""
note "signet tag agreement:"
for p in $PORTS; do
  tag="$(run_tool signet "$p" --key "$KEY" --in "$WORK/msg" 2>"$WORK/err" | tr -d '[:space:]')"
  if [ "$tag" = "$SIGNET_FIXTURE" ]; then
    ok
  else
    bad "signet: $p tag '$tag' != fixture $SIGNET_FIXTURE ($(cat "$WORK/err"))"
  fi
done
# --verify exit codes on one port (the first listed)
first="${PORTS%% *}"
if run_tool signet "$first" --key "$KEY" --in "$WORK/msg" --verify "$SIGNET_FIXTURE" >/dev/null 2>&1; then ok; else bad "signet --verify: correct tag rejected by $first"; fi
if run_tool signet "$first" --key "$KEY" --in "$WORK/msg" --verify "00000000000000000000000000000000" >/dev/null 2>&1; then bad "signet --verify: wrong tag accepted by $first"; else ok; fi
note "  done"

# --- summary ---
note ""
note "==================================="
note "Cross-port CLI integration: $pass passed, $fail failed"
[ "$fail" -eq 0 ] || exit 1
