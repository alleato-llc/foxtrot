package secretstream

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// fixtureKey is the shared key the libsodium fixtures were produced with:
// 000102...1f.
func fixtureKey() *[32]byte {
	var k [32]byte
	for i := range k {
		k[i] = byte(i)
	}
	return &k
}

func fixtureDir() string {
	return filepath.Join("..", "..", "tests", "secretstream")
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir(), name))
	if err != nil {
		t.Fatalf("reading fixture %s: %v", name, err)
	}
	return b
}

// decryptAll drives the puller over a secretstream blob with fixed chunk-size
// messages, returning the concatenated plaintext and the tag sequence.
func decryptAll(t *testing.T, key *[32]byte, blob []byte, chunk int) ([]byte, []byte, error) {
	t.Helper()
	if len(blob) < HeaderLen {
		t.Fatalf("blob too short for header: %d", len(blob))
	}
	pull, err := NewPull(key, blob[:HeaderLen])
	if err != nil {
		return nil, nil, err
	}
	defer pull.Wipe()

	body := blob[HeaderLen:]
	segLen := chunk + ALen
	var plaintext, tags []byte
	for len(body) > 0 {
		n := segLen
		if n > len(body) {
			n = len(body)
		}
		pt, tag, perr := pull.Pull(body[:n], nil)
		if perr != nil {
			return nil, nil, perr
		}
		plaintext = append(plaintext, pt...)
		tags = append(tags, tag)
		body = body[n:]
		if tag == TagFinal {
			break
		}
	}
	return plaintext, tags, nil
}

func TestDecryptFixtures(t *testing.T) {
	cases := []struct {
		name  string
		chunk int
		tags  []byte
	}{
		{"single", 4096, []byte{TagFinal}},
		{"empty", 4096, []byte{TagFinal}},
		{"multi", 64, []byte{TagMessage, TagMessage, TagMessage, TagFinal}},
		{"rekey", 64, []byte{TagMessage, TagRekey, TagMessage, TagFinal}},
	}
	key := fixtureKey()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ss := readFixture(t, c.name+".ss")
			want := readFixture(t, c.name+".pt")
			got, tags, err := decryptAll(t, key, ss, c.chunk)
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("plaintext mismatch: got %d bytes, want %d bytes", len(got), len(want))
			}
			if !bytes.Equal(tags, c.tags) {
				t.Fatalf("tag sequence mismatch: got %v, want %v", tags, c.tags)
			}
			if len(tags) == 0 || tags[len(tags)-1] != TagFinal {
				t.Fatalf("stream did not end with FINAL: %v", tags)
			}
		})
	}
}

func TestTamperRejected(t *testing.T) {
	key := fixtureKey()
	ss := readFixture(t, "single.ss")
	// Flip a byte in the message body (past the 24-byte header).
	tampered := append([]byte(nil), ss...)
	tampered[HeaderLen+1] ^= 0x01
	if _, _, err := decryptAll(t, key, tampered, 4096); err == nil {
		t.Fatal("tampered stream decrypted without error")
	}
}

func TestWrongChunkSizeRejected(t *testing.T) {
	key := fixtureKey()
	ss := readFixture(t, "multi.ss")
	// multi was produced with chunk size 64; a different size misaligns the
	// first message and must fail authentication, not silently misdecode.
	if _, _, err := decryptAll(t, key, ss, 128); err == nil {
		t.Fatal("wrong chunk size decrypted without error")
	}
}

func TestBadHeaderRejected(t *testing.T) {
	key := fixtureKey()
	if _, err := NewPull(key, make([]byte, HeaderLen-1)); err != ErrMalformedStream {
		t.Fatalf("short header: got %v, want ErrMalformedStream", err)
	}
	if _, err := NewPull(key, make([]byte, HeaderLen+1)); err != ErrMalformedStream {
		t.Fatalf("long header: got %v, want ErrMalformedStream", err)
	}
}

func TestShortMessageRejected(t *testing.T) {
	key := fixtureKey()
	pull, err := NewPull(key, make([]byte, HeaderLen))
	if err != nil {
		t.Fatalf("NewPull: %v", err)
	}
	defer pull.Wipe()
	if _, _, err := pull.Pull(make([]byte, ALen-1), nil); err != ErrMalformedStream {
		t.Fatalf("short message: got %v, want ErrMalformedStream", err)
	}
}
