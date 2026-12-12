package wire

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

// Fixed vectors, computed outside Go (shasum, xxd, base64), that client implementations in other
// languages test against too.

func TestSigningStringVector(t *testing.T) {
	body := []byte(`{"to":["47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"],"blob":"AAAA"}`)
	got := string(SigningString("POST", "/v1/send", "1765100000", "AAAAAAAAAAAAAAAAAAAAAA", body))
	want := "glass.kagerou.piru.relay.auth.v1\n" +
		"POST\n" +
		"/v1/send\n" +
		"1765100000\n" +
		"AAAAAAAAAAAAAAAAAAAAAA\n" +
		"66342d003ff959d28199630a32fd566a7994814325297d140d268b3a02908cfd"
	if got != want {
		t.Fatalf("signing string\n got %q\nwant %q", got, want)
	}
}

func TestSigningStringEmptyBodyAndQuery(t *testing.T) {
	got := string(SigningString("GET", "/v1/inbox?wait=25", "1765100000", "AAAAAAAAAAAAAAAAAAAAAA", nil))
	want := "glass.kagerou.piru.relay.auth.v1\nGET\n/v1/inbox?wait=25\n1765100000\nAAAAAAAAAAAAAAAAAAAAAA\n" +
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got != want {
		t.Fatalf("signing string\n got %q\nwant %q", got, want)
	}
}

func TestMailboxIDVector(t *testing.T) {
	// RFC 8032 §7.1 TEST 1 public key.
	pub, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	if got, want := MailboxID(ed25519.PublicKey(pub)), "If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk"; got != want {
		t.Fatalf("mailbox id = %s, want %s", got, want)
	}
}

func TestDecodeIsStrict(t *testing.T) {
	good := Encode([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	if _, err := DecodeLen(good, NonceLen); err != nil {
		t.Fatalf("canonical value refused: %v", err)
	}
	for _, bad := range []string{
		good + "==",                  // padding
		good[:10] + "\n" + good[10:], // a line break Go's decoder would skip
		good[:21] + "B",              // non-zero trailing bits
		"+" + good[1:],               // standard alphabet
		good[:21],                    // wrong length
	} {
		if _, err := DecodeLen(bad, NonceLen); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestBuckets(t *testing.T) {
	for _, n := range []int{1024, 4096, 16384, 65536, 262144, 1048576} {
		if !IsBucket(n) {
			t.Errorf("%d should be a bucket", n)
		}
	}
	for _, n := range []int{0, 1, 1023, 1025, 2048, 1048577, 4 << 20} {
		if IsBucket(n) {
			t.Errorf("%d should not be a bucket", n)
		}
	}
}

func TestSigningStringV2(t *testing.T) {
	got := string(SigningStringV2("GET", "/v1/inbox?wait=25", "1765100000", "AAAAAAAAAAAAAAAAAAAAAA", "relay.example.org", nil))
	want := "glass.kagerou.piru.relay.auth.v2\nGET\n/v1/inbox?wait=25\n1765100000\nAAAAAAAAAAAAAAAAAAAAAA\nrelay.example.org\n" +
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got != want {
		t.Fatalf("signing string:\n%q\nwant\n%q", got, want)
	}
}

func TestCanonicalHost(t *testing.T) {
	good := map[string]string{
		"relay.example.org":      "relay.example.org",
		"Relay.Example.ORG":      "relay.example.org",
		"relay.example.org.":     "relay.example.org",
		"relay.example.org:443":  "relay.example.org",
		"relay.example.org:8443": "relay.example.org:8443",
		"xn--bcher-kva.example":  "xn--bcher-kva.example",
		"localhost:8787":         "localhost:8787",
		"127.0.0.1:8787":         "127.0.0.1:8787",
	}
	for in, want := range good {
		if got, ok := CanonicalHost(in); !ok || got != want {
			t.Errorf("CanonicalHost(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	bad := []string{
		"", ".", "relay..example.org", "-relay.example.org", "relay-.example.org", "relay_1.example.org",
		"https://relay.example.org", "relay.example.org/path", "user@relay.example.org", "relay.example.org:",
		"relay.example.org:0", "relay.example.org:65536", "relay.example.org:08443", "relay.example.org:+80",
		"[::1]:8787", "::1", "bücher.example", "relay.example.org ", "relay example.org",
		strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 127) + "a",
	}
	for _, in := range bad {
		if got, ok := CanonicalHost(in); ok {
			t.Errorf("CanonicalHost(%q) accepted as %q", in, got)
		}
	}
}
