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
