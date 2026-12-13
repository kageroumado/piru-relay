package wire

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

// The app's fixture (PiruTests/Fixtures/relay-auth-vector.json in the Piru repo), so the relay
// and the Swift client sign and verify the same bytes.
func TestAppAuthVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/relay-auth-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Context string `json:"context"`
		Seed    string `json:"ed25519_seed_hex"`
		PubKey  string `json:"ed25519_public_key_base64url"`
		Mailbox string `json:"mailbox"`
		Vectors []struct {
			Method        string            `json:"method"`
			Target        string            `json:"target"`
			Body          string            `json:"body_base64url"`
			Time          int64             `json:"time"`
			Nonce         string            `json:"nonce_base64url"`
			SigningString string            `json:"signing_string_hex"`
			Headers       map[string]string `json:"headers"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Context != AuthContext {
		t.Fatalf("context %q, relay uses %q", f.Context, AuthContext)
	}
	seed, _ := hex.DecodeString(f.Seed)
	key := ed25519.NewKeyFromSeed(seed)
	pub := key.Public().(ed25519.PublicKey)
	if Encode(pub) != f.PubKey || MailboxID(pub) != f.Mailbox {
		t.Fatal("key or mailbox id differs from the app's")
	}
	for _, v := range f.Vectors {
		body, err := Decode(v.Body)
		if err != nil {
			t.Fatal(err)
		}
		got := SigningString(v.Method, v.Target, strconv.FormatInt(v.Time, 10), v.Nonce, body)
		if hex.EncodeToString(got) != v.SigningString {
			t.Errorf("%s %s: signing string differs from the app's", v.Method, v.Target)
		}
		sig, err := Decode(v.Headers["Piru-Signature"])
		if err != nil || !ed25519.Verify(pub, got, sig) {
			t.Errorf("%s %s: the app's signature does not verify", v.Method, v.Target)
		}
	}
}

// The same for auth v2 (PiruTests/Fixtures/relay-auth-v2-vector.json in the Piru repo).
func TestAppAuthV2Vector(t *testing.T) {
	raw, err := os.ReadFile("testdata/relay-auth-v2-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Context   string `json:"context"`
		Seed      string `json:"ed25519_seed_hex"`
		Canonical struct {
			Accepted []struct {
				Input     string `json:"input"`
				Canonical string `json:"canonical"`
			} `json:"accepted"`
			Rejected []string `json:"rejected"`
		} `json:"canonical_host"`
		Vectors []struct {
			Method        string            `json:"method"`
			Target        string            `json:"target"`
			Host          string            `json:"host"`
			Body          string            `json:"body_base64url"`
			Time          int64             `json:"time"`
			Nonce         string            `json:"nonce_base64url"`
			SigningString string            `json:"signing_string_hex"`
			Headers       map[string]string `json:"headers"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.Context != AuthContextV2 || len(f.Vectors) == 0 {
		t.Fatalf("context %q with %d vectors, relay uses %q", f.Context, len(f.Vectors), AuthContextV2)
	}
	if len(f.Canonical.Accepted) == 0 || len(f.Canonical.Rejected) == 0 {
		t.Fatal("the fixture has no canonical_host cases")
	}
	for _, c := range f.Canonical.Accepted {
		if got, ok := CanonicalHost(c.Input); !ok || got != c.Canonical {
			t.Errorf("CanonicalHost(%q) = %q, %v; the fixture says %q", c.Input, got, ok, c.Canonical)
		}
	}
	for _, in := range f.Canonical.Rejected {
		if got, ok := CanonicalHost(in); ok {
			t.Errorf("CanonicalHost(%q) = %q; the fixture rejects it", in, got)
		}
	}
	seed, _ := hex.DecodeString(f.Seed)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	for _, v := range f.Vectors {
		body, err := Decode(v.Body)
		if err != nil {
			t.Fatal(err)
		}
		if canonical, ok := CanonicalHost(v.Host); !ok || canonical != v.Host || v.Headers[HeaderHost] != v.Host {
			t.Errorf("%s %s: host %q is not canonical or differs from its header", v.Method, v.Target, v.Host)
		}
		got := SigningStringV2(v.Method, v.Target, strconv.FormatInt(v.Time, 10), v.Nonce, v.Host, body)
		if hex.EncodeToString(got) != v.SigningString {
			t.Errorf("%s %s: signing string differs from the fixture's", v.Method, v.Target)
		}
		sig, err := Decode(v.Headers[HeaderSignature])
		if err != nil || !ed25519.Verify(pub, got, sig) {
			t.Errorf("%s %s: the fixture's signature does not verify", v.Method, v.Target)
		}
	}
}
