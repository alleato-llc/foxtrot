// Command signet is a Poly1305 one-time MAC (RFC 8439) CLI over a file or stdin.
// It uses only the standard library plus the foxtrot poly1305 package.
//
// Poly1305 is a ONE-TIME MAC: a key must authenticate exactly one message.
// Reusing a key for a second message leaks the key and is a complete break. This
// tool exposes the raw primitive; for general use prefer the foxtrot AEAD, which
// derives a fresh one-time key per message.
package main

import (
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/alleato-llc/foxtrot/go/internal/wipe"
	"github.com/alleato-llc/foxtrot/go/poly1305"
)

const version = "0.1.0"
const tagSize = 16

const usage = `signet - Poly1305 one-time MAC (RFC 8439)

An educational implementation that has not been audited: do not use it to
protect real data.

USAGE:
    signet --key <hex> [--in <path>] [--verify <hex>]

Computes the 16-byte Poly1305 tag of a message under a 32-byte ONE-TIME key.

WARNING: Poly1305 is a ONE-TIME MAC. A key must authenticate exactly one
message; reusing a key for a second message leaks the key and is a complete
break. If that is not exactly what you want, use the foxtrot AEAD instead, which
derives a fresh one-time key per message for you.

OPTIONS:
    --key <hex>      32-byte one-time key, hex-encoded (64 hex chars) [required]
    --in <path>      message file                                    [default: stdin]
    --verify <hex>   expected tag (32 hex chars); compares in constant time and
                     exits 0 on match, 1 on mismatch (prints nothing on stdout)
    -h, --help       print this help and exit
    --version        print the version and exit

With no --verify, prints the tag as lowercase hex.`

func main() {
	ok, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "signet: %v\n", err)
		os.Exit(1)
	}
	if !ok {
		os.Exit(1)
	}
}

// run returns ok=false only for a clean verification mismatch (exit 1, no error).
func run(args []string) (bool, error) {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Println(usage)
			return true, nil
		}
		if a == "--version" {
			fmt.Println("signet " + version)
			return true, nil
		}
	}

	var keyHex, inPath, verifyHex string
	for i := 0; i < len(args); i++ {
		flag := args[i]
		val := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", flag)
			}
			i++
			return args[i], nil
		}
		var err error
		switch flag {
		case "--key":
			keyHex, err = val()
		case "--in":
			inPath, err = val()
		case "--verify":
			verifyHex, err = val()
		default:
			return false, fmt.Errorf("unknown option %q\n\n%s", flag, usage)
		}
		if err != nil {
			return false, err
		}
	}

	if keyHex == "" {
		return false, fmt.Errorf("--key is required")
	}
	keyB, err := unhex(keyHex)
	if err != nil {
		return false, fmt.Errorf("key: %w", err)
	}
	// Best-effort: lock the decoded key out of swap, and zero it before return.
	// syscall.Mlock may fail (RLIMIT_MEMLOCK, permissions, unsupported); that is
	// fine, the wipe still runs.
	_ = syscall.Mlock(keyB)
	defer wipe.Bytes(keyB)
	if len(keyB) != 32 {
		return false, fmt.Errorf("key must be 32 bytes, got %d", len(keyB))
	}
	var key [32]byte
	copy(key[:], keyB)
	defer wipe.Bytes(key[:])

	message, err := readInput(inPath)
	if err != nil {
		return false, err
	}
	tag := poly1305.MAC(&key, message)

	if verifyHex == "" {
		fmt.Println(hex.EncodeToString(tag[:]))
		return true, nil
	}

	expected, err := unhex(verifyHex)
	if err != nil {
		return false, fmt.Errorf("verify: %w", err)
	}
	if len(expected) != tagSize {
		return false, fmt.Errorf("expected tag must be %d bytes, got %d", tagSize, len(expected))
	}
	return subtle.ConstantTimeCompare(tag[:], expected) == 1, nil
}

func unhex(s string) ([]byte, error) {
	return hex.DecodeString(strings.Join(strings.Fields(s), ""))
}

func readInput(path string) ([]byte, error) {
	if path == "" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, fmt.Errorf("reading stdin: %w", err)
		}
		return b, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return b, nil
}
