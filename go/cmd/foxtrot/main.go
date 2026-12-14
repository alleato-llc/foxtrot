// Command foxtrot is a ChaCha-Poly1305 authenticated-encryption CLI over files or
// stdio, using the FXS1 chunked streaming format. It supports the
// ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305 variants via --variant, using only
// the standard library plus the foxtrot chacha20poly1305 package.
//
// The on-disk layout is FXS1 (a 9-byte header then authenticated chunks); see the
// chacha20poly1305 stream API. Both directions run in constant memory and work on
// pipes: encrypt writes the header then each chunk's ct || tag as it is sealed, and
// decrypt verifies each chunk before releasing its plaintext. The Rust and
// TypeScript foxtrot CLIs use the identical format and variants, so their outputs
// decrypt across all three.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/alleato-llc/foxtrot/go/chacha20poly1305"
	"github.com/alleato-llc/foxtrot/go/internal/wipe"
	"github.com/alleato-llc/foxtrot/go/secretstream"
)

const version = "0.1.0"

const usage = `foxtrot - ChaCha-Poly1305 authenticated encryption (FXS1 streaming format)

An educational implementation that has not been audited: do not use it to
protect real data.

USAGE:
    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]

ARGS:
    encrypt    input is plaintext; output is an FXS1 stream (header + authenticated chunks)
    decrypt    input is an FXS1 stream; output is the recovered plaintext

OPTIONS:
    --key <hex>       32-byte key, hex-encoded (64 hex chars)         [required]
    --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or
                      24 bytes (48 hex chars) for xchacha20           [required]
    --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: chacha20]
    --aad <hex>       associated data, hex-encoded                    [default: empty]
    --format <name>   fxs1 (default) | secretstream                   [default: fxs1]
    --chunk-size <n>  secretstream message size, bytes (decrypt only) [default: 4096]
    --in <path>       input file                                      [default: stdin]
    --out <path>      output file                                     [default: stdout]
    -h, --help        print this help and exit
    --version         print the version and exit

VARIANTS:
    chacha20    the standard ChaCha20-Poly1305 (RFC 8439)
    xchacha20   24-byte nonce (safe to pick at random); standard, draft-verified
    chacha12    reduced-round speed variant; nonstandard, no official vectors
    chacha8     reduced-round speed variant; nonstandard, no official vectors

FORMATS:
    fxs1            the foxtrot FXS1 chunked streaming format (default)
    secretstream    decrypt a libsodium crypto_secretstream file (decrypt only;
                    needs --key and the --chunk-size used to encrypt; no
                    --nonce / --variant / --aad). secretstream is a streaming
                    API, not a fixed container, so the chunk size is out of band:
                    a wrong --chunk-size fails authentication.

The output is the FXS1 chunked streaming format: a 9-byte header followed by
64 KiB plaintext chunks, each authenticated. Large files encrypt and decrypt in
constant memory, on pipes, with each chunk verified before its plaintext is
released. A key and nonce must never be reused together for two different messages.`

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
	var formatName, chunkStr string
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
		case "--format":
			formatName, err = val()
		case "--chunk-size":
			chunkStr, err = val()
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

	// The output format. secretstream is libsodium interop (decrypt only) and
	// takes a different validation path: it needs --key and --chunk-size, but no
	// --nonce / --variant / --aad.
	switch formatName {
	case "", "fxs1":
		formatName = "fxs1"
	case "secretstream":
	default:
		return fmt.Errorf("unknown --format %q (fxs1|secretstream)", formatName)
	}

	if keyHex == "" {
		return fmt.Errorf("--key is required")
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
	var key [32]byte
	copy(key[:], keyB)
	defer wipe.Bytes(key[:])

	if formatName == "secretstream" {
		if encrypting {
			return fmt.Errorf("--format secretstream is decrypt-only (foxtrot does not produce secretstream files)")
		}
		chunk := 4096
		if chunkStr != "" {
			chunk, err = strconv.Atoi(chunkStr)
			if err != nil || chunk <= 0 {
				return fmt.Errorf("--chunk-size must be a positive integer")
			}
		}
		return doDecryptSecretStream(&key, chunk, inPath, outPath)
	}

	variant, err := parseVariant(variantName)
	if err != nil {
		return err
	}

	if nonceHex == "" {
		return fmt.Errorf("--nonce is required")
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

	if encrypting {
		return doEncrypt(variant, &key, nonce, aad, inPath, outPath)
	}
	return doDecrypt(variant, &key, nonce, aad, inPath, outPath)
}

// openReader returns a buffered reader over a file or stdin, plus a closer.
func openReader(path string) (io.Reader, func(), error) {
	if path == "" {
		return bufio.NewReader(os.Stdin), func() {}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return bufio.NewReader(f), func() { f.Close() }, nil
}

// openWriter returns a buffered writer over a file or stdout, a flush+close, and
// the underlying file (nil for stdout) so a partial output can be removed.
func openWriter(path string) (*bufio.Writer, *os.File, error) {
	if path == "" {
		return bufio.NewWriter(os.Stdout), nil, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, nil, fmt.Errorf("writing %s: %w", path, err)
	}
	return bufio.NewWriter(f), f, nil
}

// readFill reads exactly len(buf) bytes, or fewer at EOF. It returns the count.
func readFill(r io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(r, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return n, nil
	}
	return n, err
}

// doEncrypt writes the header, reads ChunkSize plaintext at a time, seals each
// chunk, and writes ct || tag as it comes. Constant memory.
func doEncrypt(variant chacha20poly1305.Variant, key *[32]byte, nonce, aad []byte, inPath, outPath string) error {
	enc, header, err := chacha20poly1305.NewStreamEncryptor(variant, key, nonce, aad)
	if err != nil {
		return aeadErr(err, variant)
	}
	defer enc.Wipe()

	reader, closeR, err := openReader(inPath)
	if err != nil {
		return err
	}
	defer closeR()

	writer, _, err := openWriter(outPath)
	if err != nil {
		return err
	}

	if _, err := writer.Write(header[:]); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}

	buf := make([]byte, int(chacha20poly1305.ChunkSize))
	for {
		n, err := readFill(reader, buf)
		if err != nil {
			return fmt.Errorf("reading input: %w", err)
		}
		if n == 0 {
			break
		}
		out := enc.Update(buf[:n])
		if len(out) > 0 {
			if _, err := writer.Write(out); err != nil {
				return fmt.Errorf("writing output: %w", err)
			}
		}
		if n < len(buf) {
			break
		}
	}
	if _, err := writer.Write(enc.Finalize()); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}
	if err := writer.Flush(); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}
	return nil
}

// doDecrypt reads the 9-byte header, builds the decryptor, then reads segments of
// ChunkSize + TagSize bytes with one-segment look-ahead to mark the last. It
// verifies each chunk before writing it. On auth failure it deletes any --out file
// and fails. Constant memory.
func doDecrypt(variant chacha20poly1305.Variant, key *[32]byte, nonce, aad []byte, inPath, outPath string) error {
	reader, closeR, err := openReader(inPath)
	if err != nil {
		return err
	}
	defer closeR()

	var header [chacha20poly1305.HeaderSize]byte
	got, err := readFill(reader, header[:])
	if err != nil {
		return fmt.Errorf("reading input: %w", err)
	}
	if got < chacha20poly1305.HeaderSize {
		return fmt.Errorf("input is too short to contain an FXS1 header")
	}
	if _, err := chacha20poly1305.DecodeHeader(header[:]); err != nil {
		return aeadErr(err, variant)
	}

	dec, err := chacha20poly1305.NewStreamDecryptor(&variant, key, nonce, header[:], aad)
	if err != nil {
		return aeadErr(err, variant)
	}
	defer dec.Wipe()

	writer, outFile, err := openWriter(outPath)
	if err != nil {
		return err
	}

	segLen := int(chacha20poly1305.ChunkSize) + chacha20poly1305.TagSize

	// One-segment look-ahead: hold a segment until we know whether more bytes
	// follow. A segment is the last iff the read after it yields nothing.
	current := make([]byte, segLen)
	curLen, err := readFill(reader, current)
	if err != nil {
		return fmt.Errorf("reading input: %w", err)
	}

	failAuth := func() error {
		// Verify-before-emit failed: nothing further is written. Discard buffered
		// output, close any file, and remove a partial --out file.
		if outFile != nil {
			outFile.Close()
			if outPath != "" {
				os.Remove(outPath)
			}
		}
		return fmt.Errorf("authentication failed")
	}

	next := make([]byte, segLen)
	for {
		nextLen, err := readFill(reader, next)
		if err != nil {
			return fmt.Errorf("reading input: %w", err)
		}
		isLast := nextLen == 0

		pt, derr := dec.DecryptChunk(current[:curLen], isLast)
		if derr != nil {
			return failAuth()
		}
		if _, werr := writer.Write(pt); werr != nil {
			return fmt.Errorf("writing output: %w", werr)
		}

		if isLast {
			break
		}
		current, next = next, current
		curLen = nextLen
	}

	if err := writer.Flush(); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}
	if outFile != nil {
		if err := outFile.Close(); err != nil {
			return fmt.Errorf("writing output: %w", err)
		}
	}
	return nil
}

// doDecryptSecretStream decrypts a libsodium secretstream file (interop). It
// reads the 24-byte header, then reads fixed chunk + ALen byte messages,
// verify-and-decrypts each, and stops at the FINAL tag. The chunk size must
// match the encrypter; a wrong size fails the first message's authentication. On
// auth failure or truncation, it deletes any --out file. The stream is truncated
// if it ends before a FINAL message.
func doDecryptSecretStream(key *[32]byte, chunk int, inPath, outPath string) error {
	reader, closeR, err := openReader(inPath)
	if err != nil {
		return err
	}
	defer closeR()

	var header [secretstream.HeaderLen]byte
	got, err := readFill(reader, header[:])
	if err != nil {
		return fmt.Errorf("reading input: %w", err)
	}
	if got < secretstream.HeaderLen {
		return fmt.Errorf("input is too short to contain a secretstream header")
	}
	pull, err := secretstream.NewPull(key, header[:])
	if err != nil {
		return fmt.Errorf("input is not a valid secretstream")
	}
	defer pull.Wipe()

	writer, outFile, err := openWriter(outPath)
	if err != nil {
		return err
	}

	fail := func(msg string) error {
		if outFile != nil {
			outFile.Close()
			if outPath != "" {
				os.Remove(outPath)
			}
		}
		return fmt.Errorf("%s", msg)
	}

	segLen := chunk + secretstream.ALen
	buf := make([]byte, segLen)
	for {
		n, err := readFill(reader, buf)
		if err != nil {
			return fmt.Errorf("reading input: %w", err)
		}
		if n == 0 {
			// Ran out of input before a FINAL message: truncated stream.
			return fail("secretstream is truncated (no final message)")
		}
		plaintext, tag, perr := pull.Pull(buf[:n], nil)
		if perr != nil {
			return fail("authentication failed")
		}
		if _, werr := writer.Write(plaintext); werr != nil {
			return fmt.Errorf("writing output: %w", werr)
		}
		if tag == secretstream.TagFinal {
			break
		}
	}

	if err := writer.Flush(); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}
	if outFile != nil {
		if err := outFile.Close(); err != nil {
			return fmt.Errorf("writing output: %w", err)
		}
	}
	return nil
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
	if err == chacha20poly1305.ErrMalformedStream {
		return fmt.Errorf("input is not a valid FXS1 stream")
	}
	if err == chacha20poly1305.ErrMessageTooLong {
		return fmt.Errorf("a chunk is too long for one message")
	}
	return err
}

func unhex(s string) ([]byte, error) {
	return hex.DecodeString(strings.Join(strings.Fields(s), ""))
}
