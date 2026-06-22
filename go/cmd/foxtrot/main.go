// Command foxtrot is a ChaCha-Poly1305 authenticated-encryption CLI over files or
// stdio. It supports the ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305 variants
// via --variant, using only the standard library plus the foxtrot
// chacha20poly1305 package.
//
// The on-disk layout is the standard combined-AEAD framing: encrypt writes the
// ciphertext followed by the 16-byte tag, and decrypt expects the same. The Rust
// and TypeScript foxtrot CLIs use the identical layout and variants, so their
// outputs decrypt across all three.
package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/alleato-llc/foxtrot/go/chacha20poly1305"
	"github.com/alleato-llc/foxtrot/go/internal/wipe"
)

const version = "0.1.0"

const usage = `foxtrot - ChaCha-Poly1305 authenticated encryption (RFC 8439 + variants)

USAGE:
    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]

ARGS:
    encrypt    input is plaintext; output is ciphertext followed by the 16-byte tag
    decrypt    input is ciphertext followed by the 16-byte tag; output is plaintext

OPTIONS:
    --key <hex>       32-byte key, hex-encoded (64 hex chars)         [required]
    --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or
                      24 bytes (48 hex chars) for xchacha20           [required]
    --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: chacha20]
    --aad <hex>       associated data, hex-encoded                    [default: empty]
    --in <path>       input file                                      [default: stdin]
    --out <path>      output file                                     [default: stdout]
    -h, --help        print this help and exit
    --version         print the version and exit

VARIANTS:
    chacha20    the standard ChaCha20-Poly1305 (RFC 8439)
    xchacha20   24-byte nonce (safe to pick at random); standard, draft-verified
    chacha12    reduced-round speed variant; nonstandard, no official vectors
    chacha8     reduced-round speed variant; nonstandard, no official vectors

A key and nonce must never be reused together for two different messages.`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "foxtrot: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			fmt.Println(usage)
			return nil
		}
		if a == "--version" {
			fmt.Println("foxtrot " + version)
			return nil
		}
	}

	if len(args) == 0 {
		return fmt.Errorf("missing command\n\n%s", usage)
	}
	cmd := args[0]
	var encrypting bool
	switch cmd {
	case "encrypt":
		encrypting = true
	case "decrypt":
		encrypting = false
	default:
		return fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
	}

	var keyHex, nonceHex, aadHex, variantName, inPath, outPath string
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		flag := rest[i]
		val := func() (string, error) {
			if i+1 >= len(rest) {
				return "", fmt.Errorf("%s needs a value", flag)
			}
			i++
			return rest[i], nil
		}
		var err error
		switch flag {
		case "--key":
			keyHex, err = val()
		case "--nonce":
			nonceHex, err = val()
		case "--aad":
			aadHex, err = val()
		case "--variant":
			variantName, err = val()
		case "--in":
			inPath, err = val()
		case "--out":
			outPath, err = val()
		default:
			return fmt.Errorf("unknown option %q\n\n%s", flag, usage)
		}
		if err != nil {
			return err
		}
	}

	variant, err := parseVariant(variantName)
	if err != nil {
		return err
	}

	if keyHex == "" {
		return fmt.Errorf("--key is required")
	}
	if nonceHex == "" {
		return fmt.Errorf("--nonce is required")
	}
	keyB, err := unhex(keyHex)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	// Best-effort: lock the decoded key out of swap, and zero it before return.
	// syscall.Mlock may fail (RLIMIT_MEMLOCK, permissions, unsupported); that is
	// fine, the wipe still runs.
	_ = syscall.Mlock(keyB)
	defer wipe.Bytes(keyB)
	if len(keyB) != 32 {
		return fmt.Errorf("key must be 32 bytes, got %d", len(keyB))
	}
	nonce, err := unhex(nonceHex)
	if err != nil {
		return fmt.Errorf("nonce: %w", err)
	}
	var aad []byte
	if aadHex != "" {
		if aad, err = unhex(aadHex); err != nil {
			return fmt.Errorf("aad: %w", err)
		}
	}
	var key [32]byte
	copy(key[:], keyB)
	defer wipe.Bytes(key[:])

	input, err := readInput(inPath)
	if err != nil {
		return err
	}

	var output []byte
	if encrypting {
		ct, tag, err := chacha20poly1305.Seal(variant, &key, nonce, aad, input)
		if err != nil {
			return aeadErr(err, variant)
		}
		output = append(ct, tag[:]...)
	} else {
		if len(input) < chacha20poly1305.TagSize {
			return fmt.Errorf("input is too short to contain a tag")
		}
		ct := input[:len(input)-chacha20poly1305.TagSize]
		tag := input[len(input)-chacha20poly1305.TagSize:]
		pt, err := chacha20poly1305.Open(variant, &key, nonce, aad, ct, tag)
		if err != nil {
			return aeadErr(err, variant)
		}
		output = pt
	}

	return writeOutput(outPath, output)
}

func parseVariant(name string) (chacha20poly1305.Variant, error) {
	switch name {
	case "", "chacha20":
		return chacha20poly1305.ChaCha20Poly1305, nil
	case "chacha8":
		return chacha20poly1305.ChaCha8Poly1305, nil
	case "chacha12":
		return chacha20poly1305.ChaCha12Poly1305, nil
	case "xchacha20":
		return chacha20poly1305.XChaCha20Poly1305, nil
	default:
		return 0, fmt.Errorf("unknown variant %q (chacha8|chacha12|chacha20|xchacha20)", name)
	}
}

func aeadErr(err error, variant chacha20poly1305.Variant) error {
	if err == chacha20poly1305.ErrNonceSize {
		n := variant.NonceSize()
		return fmt.Errorf("--nonce must be %d bytes (%d hex chars) for this variant", n, n*2)
	}
	if err == chacha20poly1305.ErrOpen {
		return fmt.Errorf("authentication failed")
	}
	return err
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

func writeOutput(path string, data []byte) error {
	if path == "" {
		if _, err := os.Stdout.Write(data); err != nil {
			return fmt.Errorf("writing stdout: %w", err)
		}
		return nil
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}
