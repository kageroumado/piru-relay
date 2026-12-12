package push

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const apnsToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func pkcs8PEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// splitJWT decodes a compact JWS into its header, claims and raw signature.
func splitJWT(t *testing.T, tok string) (map[string]any, map[string]any, string, []byte) {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d parts", len(parts))
	}
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("JWT segment not base64url-nopad: %v", err)
		}
		return b
	}
	var h, c map[string]any
	if err := json.Unmarshal(dec(parts[0]), &h); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(dec(parts[1]), &c); err != nil {
		t.Fatal(err)
	}
	return h, c, parts[0] + "." + parts[1], dec(parts[2])
}

func TestPayloadsCarryNoContent(t *testing.T) {
	if got := string(APNsPayload()); got != `{"aps":{"content-available":1}}` {
		t.Fatalf("APNs payload = %s", got)
	}
	got, err := FCMMessage("tok_en:123456789012345")
	if err != nil {
		t.Fatal(err)
	}
	want := `{"message":{"token":"tok_en:123456789012345","data":{},"android":{"collapse_key":"piru.sync","priority":"NORMAL","ttl":"86400s"}}}`
	if string(got) != want {
		t.Fatalf("FCM message\n got %s\nwant %s", got, want)
	}
}

func TestAPNsProviderTokenSignature(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAPNsKey(pkcs8PEM(t, key))
	if err != nil {
		t.Fatal(err)
	}
	a := newAPNs(parsed, APNsConfig{KeyID: "ABC123DEFG", TeamID: "TEAM123456", Topic: "glass.kagerou.piru"}, http.DefaultClient)
	fixed := time.Unix(1765100000, 0)
	a.now = func() time.Time { return fixed }

	tok, err := a.providerToken()
	if err != nil {
		t.Fatal(err)
	}
	h, c, input, sig := splitJWT(t, tok)
	if h["alg"] != "ES256" || h["kid"] != "ABC123DEFG" || len(h) != 2 {
		t.Fatalf("header = %v", h)
	}
	if c["iss"] != "TEAM123456" || c["iat"] != float64(1765100000) || len(c) != 2 {
		t.Fatalf("claims = %v", c)
	}
	if len(sig) != 64 {
		t.Fatalf("ES256 signature is %d bytes, want raw r||s of 64", len(sig))
	}
	digest := sha256.Sum256([]byte(input))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(&key.PublicKey, digest[:], r, s) {
		t.Fatal("ES256 signature does not verify")
	}

	again, _ := a.providerToken()
	if again != tok {
		t.Fatal("provider token was not reused within its lifetime")
	}
	a.now = func() time.Time { return fixed.Add(apnsTokenLifetime) }
	if renewed, _ := a.providerToken(); renewed == tok {
		t.Fatal("provider token was not renewed after its lifetime")
	}
}

func TestParseAPNsKeyRefusesOtherKeys(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := ParseAPNsKey(pkcs8PEM(t, rk)); err == nil {
		t.Fatal("accepted an RSA key")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := ParseAPNsKey(pkcs8PEM(t, p384)); err == nil {
		t.Fatal("accepted a P-384 key")
	}
}

func TestAPNsRequest(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var got *http.Request
	var body []byte
	status, reason := http.StatusOK, ""
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"reason":"` + reason + `"}`))
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	a := newAPNs(key, APNsConfig{KeyID: "ABC123DEFG", TeamID: "TEAM123456", Topic: "glass.kagerou.piru"}, srv.Client())
	a.production, a.sandbox = srv.URL+"/prod", srv.URL+"/sandbox"

	if err := a.Notify(context.Background(), Target{Platform: PlatformAPNs, Token: apnsToken, Sandbox: true, Mailbox: "mbA"}); err != nil {
		t.Fatal(err)
	}
	collapse := got.Header.Get("apns-collapse-id")
	if len(collapse) == 0 || len(collapse) > 64 || strings.Contains(collapse, "mbA") {
		t.Errorf("apns-collapse-id = %q, want a hash of at most 64 bytes", collapse)
	}
	if err := a.Notify(context.Background(), Target{Platform: PlatformAPNs, Token: apnsToken, Sandbox: true, Mailbox: "mbA"}); err != nil || got.Header.Get("apns-collapse-id") != collapse {
		t.Errorf("collapse id for one mailbox changed: %q, %v", got.Header.Get("apns-collapse-id"), err)
	}
	if err := a.Notify(context.Background(), Target{Platform: PlatformAPNs, Token: apnsToken, Sandbox: true, Mailbox: "mbB"}); err != nil || got.Header.Get("apns-collapse-id") == collapse {
		t.Errorf("two mailboxes share a collapse id: %v", err)
	}
	if got.ProtoMajor != 2 {
		t.Errorf("APNs request used HTTP/%d", got.ProtoMajor)
	}
	if got.URL.Path != "/sandbox/3/device/"+apnsToken {
		t.Errorf("path = %s", got.URL.Path)
	}
	for k, v := range map[string]string{"apns-topic": "glass.kagerou.piru", "apns-push-type": "background", "apns-priority": "5"} {
		if got.Header.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, got.Header.Get(k), v)
		}
	}
	if !strings.HasPrefix(got.Header.Get("authorization"), "bearer ") {
		t.Errorf("authorization = %q", got.Header.Get("authorization"))
	}
	if string(body) != string(APNsPayload()) {
		t.Errorf("body = %s", body)
	}

	status, reason = http.StatusGone, "Unregistered"
	if err := a.Notify(context.Background(), Target{Platform: PlatformAPNs, Token: apnsToken}); !errors.Is(err, ErrUnregistered) {
		t.Errorf("410 gave %v, want ErrUnregistered", err)
	}
	if got.URL.Path != "/prod/3/device/"+apnsToken {
		t.Errorf("production path = %s", got.URL.Path)
	}
	status, reason = http.StatusForbidden, "ExpiredProviderToken"
	err := a.Notify(context.Background(), Target{Platform: PlatformAPNs, Token: apnsToken})
	if err == nil || strings.Contains(err.Error(), apnsToken) {
		t.Errorf("403 gave %v", err)
	}
	if a.jwt != "" {
		t.Error("expired provider token was kept")
	}
}

func TestFCMAssertionAndSend(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var exchanges atomic.Int32
	var sent []byte
	var auth string
	sendStatus := http.StatusOK
	var assertion string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			http.Error(w, "grant", 400)
			return
		}
		assertion = r.Form.Get("assertion")
		_, _ = w.Write([]byte(`{"access_token":"ya29.test","expires_in":3599,"token_type":"Bearer"}`))
	})
	mux.HandleFunc("POST /v1/projects/piru-test/messages:send", func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("authorization")
		sent, _ = io.ReadAll(r.Body)
		w.WriteHeader(sendStatus)
		if sendStatus != http.StatusOK {
			_, _ = w.Write([]byte(`{"error":{"code":404,"status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}`))
		}
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	sa := ServiceAccount{
		Type: "service_account", ProjectID: "piru-test",
		PrivateKey:  string(pkcs8PEM(t, rk)),
		ClientEmail: "relay@piru-test.iam.gserviceaccount.com",
		TokenURI:    fcmTokenURL,
	}
	f, err := newFCM(sa, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if f.sendURL != "https://fcm.googleapis.com/v1/projects/piru-test/messages:send" {
		t.Fatalf("send URL = %s", f.sendURL)
	}
	f.tokenURL = srv.URL + "/token"
	f.sendURL = srv.URL + "/v1/projects/piru-test/messages:send"
	fixed := time.Unix(1765100000, 0)
	f.now = func() time.Time { return fixed }

	token := "dGVzdA:APA91bH-test_token_0123456789"
	for range 2 {
		if err := f.Notify(context.Background(), Target{Platform: PlatformFCM, Token: token}); err != nil {
			t.Fatal(err)
		}
	}
	if exchanges.Load() != 1 {
		t.Errorf("access token exchanged %d times, want 1 (cached)", exchanges.Load())
	}
	if auth != "Bearer ya29.test" {
		t.Errorf("authorization = %q", auth)
	}
	want, _ := FCMMessage(token)
	if string(sent) != string(want) {
		t.Errorf("sent %s", sent)
	}

	h, c, input, sig := splitJWT(t, assertion)
	if h["alg"] != "RS256" || h["typ"] != "JWT" {
		t.Errorf("header = %v", h)
	}
	wantClaims := map[string]any{
		"iss": sa.ClientEmail, "scope": fcmScope, "aud": srv.URL + "/token",
		"iat": float64(1765100000), "exp": float64(1765103600),
	}
	if len(c) != len(wantClaims) {
		t.Errorf("claims = %v", c)
	}
	for k, v := range wantClaims {
		if c[k] != v {
			t.Errorf("claim %s = %v, want %v", k, c[k], v)
		}
	}
	digest := sha256.Sum256([]byte(input))
	if err := rsa.VerifyPKCS1v15(&rk.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Errorf("RS256 signature does not verify: %v", err)
	}

	sendStatus = http.StatusNotFound
	if err := f.Notify(context.Background(), Target{Platform: PlatformFCM, Token: token}); !errors.Is(err, ErrUnregistered) {
		t.Errorf("UNREGISTERED gave %v", err)
	}
}

func TestFCMRefusesForeignTokenURI(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	sa := ServiceAccount{
		Type: "service_account", ProjectID: "piru-test", PrivateKey: string(pkcs8PEM(t, rk)),
		ClientEmail: "relay@piru-test.iam.gserviceaccount.com", TokenURI: "https://attacker.example/token",
	}
	if _, err := newFCM(sa, http.DefaultClient); err == nil {
		t.Fatal("accepted a foreign token_uri")
	}
}

func TestTransportErrorHidesURL(t *testing.T) {
	err := transportError(&url.Error{Op: "Post", URL: "https://api.push.apple.com/3/device/" + apnsToken, Err: errors.New("dial tcp: timeout")})
	if strings.Contains(err.Error(), apnsToken) {
		t.Fatalf("error leaks the token: %v", err)
	}
}

func TestValidToken(t *testing.T) {
	if !ValidToken(PlatformAPNs, apnsToken) || ValidToken(PlatformAPNs, apnsToken+"/../x") {
		t.Error("APNs token validation")
	}
	if !ValidToken(PlatformFCM, "abc:DEF-ghi_0123456789") || ValidToken(PlatformFCM, "abc def 0123456789") {
		t.Error("FCM token validation")
	}
	if ValidToken("webpush", apnsToken) {
		t.Error("unknown platform accepted")
	}
}

type memTokens struct {
	mu      sync.Mutex
	targets map[string]Target
	cleared []string
	batches int
}

func (m *memTokens) PushTarget(mb string) (Target, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.targets[mb]
	return t, ok, nil
}

func (m *memTokens) PushTargets(mbs []string) (map[string]Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.batches++
	out := map[string]Target{}
	for _, mb := range mbs {
		if t, ok := m.targets[mb]; ok {
			out[mb] = t
		}
	}
	return out, nil
}

func (m *memTokens) ClearPushToken(mb, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.targets[mb].Token == token {
		delete(m.targets, mb)
		m.cleared = append(m.cleared, mb)
	}
	return nil
}

type countingNotifier struct {
	mu    sync.Mutex
	calls []Target
	err   error
}

func (c *countingNotifier) Notify(_ context.Context, t Target) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, t)
	return c.err
}

func (c *countingNotifier) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

func TestDispatcherCoalesces(t *testing.T) {
	tokens := &memTokens{targets: map[string]Target{"mb1": {Platform: PlatformAPNs, Token: apnsToken}}}
	n := &countingNotifier{}
	d := NewDispatcher(tokens, map[string]Notifier{PlatformAPNs: n}, 200*time.Millisecond, slog.New(slog.DiscardHandler))
	defer d.Close()

	d.Arrived("mb1")
	waitFor(t, func() bool { return n.count() == 1 })
	for range 10 {
		d.Arrived("mb1")
	}
	time.Sleep(50 * time.Millisecond)
	if n.count() != 1 {
		t.Fatalf("pushed %d times inside the interval, want 1", n.count())
	}
	waitFor(t, func() bool { return n.count() == 2 })
	time.Sleep(300 * time.Millisecond)
	if n.count() != 2 {
		t.Fatalf("pushed %d times, want 2 (ten arrivals folded into one)", n.count())
	}

	d.Arrived("no-token")
	d.Flush()
	time.Sleep(50 * time.Millisecond)
	if n.count() != 2 {
		t.Fatal("pushed to a mailbox without a token")
	}
}

func TestDispatcherForgetsRejectedToken(t *testing.T) {
	tokens := &memTokens{targets: map[string]Target{"mb1": {Platform: PlatformFCM, Token: "abc:DEF-ghi_0123456789"}}}
	n := &countingNotifier{err: ErrUnregistered}
	d := NewDispatcher(tokens, map[string]Notifier{PlatformFCM: n}, time.Millisecond, slog.New(slog.DiscardHandler))
	defer d.Close()
	d.Arrived("mb1")
	waitFor(t, func() bool {
		tokens.mu.Lock()
		defer tokens.mu.Unlock()
		return len(tokens.cleared) == 1
	})
}

func TestDispatcherDisabled(t *testing.T) {
	d := NewDispatcher(&memTokens{}, map[string]Notifier{PlatformAPNs: nil}, time.Millisecond, slog.New(slog.DiscardHandler))
	if d.Enabled() {
		t.Fatal("enabled with no notifiers")
	}
	d.Arrived("mb1")
	d.Close()
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDispatcherKeepsNoStateWithoutToken(t *testing.T) {
	tokens := &memTokens{targets: map[string]Target{"fcm-only": {Platform: PlatformFCM, Token: "abc:DEF-ghi_0123456789"}}}
	n := &countingNotifier{}
	d := NewDispatcher(tokens, map[string]Notifier{PlatformAPNs: n}, time.Minute, slog.New(slog.DiscardHandler))
	defer d.Close()
	for i := range 1000 {
		d.Arrived(fmt.Sprintf("never-registered-%d", i))
	}
	d.Arrived("fcm-only") // a token for a service this relay has no credentials for
	d.Flush()
	d.mu.Lock()
	states := len(d.state)
	d.mu.Unlock()
	if states != 0 {
		t.Fatalf("%d mailboxes without a usable token got push state", states)
	}
}

func TestDispatcherReadsAnArrivalBatchInOneQuery(t *testing.T) {
	targets := map[string]Target{}
	var mbs []string
	for i := range 32 {
		mb := fmt.Sprintf("mb%d", i)
		mbs = append(mbs, mb)
		targets[mb] = Target{Platform: PlatformAPNs, Token: apnsToken}
	}
	tokens := &memTokens{targets: targets}
	n := &countingNotifier{}
	d := NewDispatcher(tokens, map[string]Notifier{PlatformAPNs: n}, time.Minute, slog.New(slog.DiscardHandler))
	defer d.Close()
	d.Arrived(mbs...)
	d.Flush()
	tokens.mu.Lock()
	batches := tokens.batches
	tokens.mu.Unlock()
	if batches != 1 {
		t.Fatalf("%d token queries for one 32-mailbox arrival, want 1", batches)
	}
	waitFor(t, func() bool { return n.count() == 32 })
}

type slowTokens struct {
	*memTokens
	release chan struct{}
}

func (s slowTokens) PushTargets(mbs []string) (map[string]Target, error) {
	<-s.release
	return s.memTokens.PushTargets(mbs)
}

func TestArrivedReturnsWithoutWaitingForTheStore(t *testing.T) {
	tokens := slowTokens{&memTokens{targets: map[string]Target{}}, make(chan struct{})}
	d := NewDispatcher(tokens, map[string]Notifier{PlatformAPNs: &countingNotifier{}}, time.Minute, slog.New(slog.DiscardHandler))
	defer func() { close(tokens.release); d.Close() }()
	done := make(chan struct{})
	go func() {
		d.Arrived("mb1", "mb2")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Arrived blocked on the token query")
	}
}

// Items from strangers wake a mailbox at most once per StrangerInterval: the
// first at once, the rest folded into one push at the window's end. A peer's item still wakes
// within the short interval, and brings a deferred stranger's push forward with it.
func TestDispatcherStrangerWindow(t *testing.T) {
	tokens := &memTokens{targets: map[string]Target{"mb1": {Platform: PlatformAPNs, Token: apnsToken}}}
	n := &countingNotifier{}
	d := NewDispatcher(tokens, map[string]Notifier{PlatformAPNs: n}, 10*time.Millisecond, slog.New(slog.DiscardHandler))
	d.strangerInterval = 400 * time.Millisecond
	defer d.Close()

	start := time.Now()
	d.ArrivedFromStranger("mb1")
	waitFor(t, func() bool { return n.count() == 1 })
	for range 5 {
		d.ArrivedFromStranger("mb1")
	}
	time.Sleep(150 * time.Millisecond)
	if n.count() != 1 {
		t.Fatalf("pushed %d times inside the stranger window, want 1", n.count())
	}
	waitFor(t, func() bool { return n.count() == 2 })
	if gap := time.Since(start); gap < 400*time.Millisecond {
		t.Fatalf("second stranger push after %v, want the window's end", gap)
	}
	time.Sleep(100 * time.Millisecond)
	if n.count() != 2 {
		t.Fatalf("pushed %d times, want 2 (five arrivals folded into one)", n.count())
	}

	// Inside the next window a stranger's item waits, and a peer's item wakes at once,
	// carrying it.
	d.ArrivedFromStranger("mb1")
	time.Sleep(50 * time.Millisecond)
	if n.count() != 2 {
		t.Fatal("a stranger's item inside the window woke the device")
	}
	d.Arrived("mb1")
	waitFor(t, func() bool { return n.count() == 3 })
	time.Sleep(450 * time.Millisecond)
	if n.count() != 3 {
		t.Fatalf("pushed %d times, want 3 (the stranger's push went with the peer's)", n.count())
	}

	// Peers alone keep the short interval.
	for range 3 {
		d.Arrived("mb1")
		time.Sleep(30 * time.Millisecond)
	}
	waitFor(t, func() bool { return n.count() == 6 })

	// Sweep keeps a mailbox's state while its stranger window is open.
	d.ArrivedFromStranger("mb1")
	waitFor(t, func() bool { return n.count() == 7 })
	time.Sleep(20 * time.Millisecond)
	d.Sweep()
	d.mu.Lock()
	kept := d.state["mb1"] != nil
	d.mu.Unlock()
	if !kept {
		t.Fatal("Sweep dropped a mailbox inside its stranger window")
	}
}
