package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kageroumado/piru-relay/internal/store"
	"github.com/kageroumado/piru-relay/wire"
)

const testOrigin = "https://app.test"

// webRelay starts a relay that allows origins, on e's clock.
func webRelay(t *testing.T, e *env, tweak func(*Limits), origins ...string) (*Server, *httptest.Server) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	lim := DefaultLimits()
	if tweak != nil {
		tweak(&lim)
	}
	r := New(Options{Store: st, Clock: e.clock, Limits: lim, Hosts: []string{testHost}, WebOrigins: origins})
	// Requests are signed "now", which has to fall after this relay's start and its margin.
	e.clock.Advance(10 * time.Second)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return r, srv
}

// preflight asks url what a page at origin may send, as a browser does before a signed request.
func preflight(t *testing.T, url, origin string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodOptions, url, nil)
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "piru-host,piru-key,piru-nonce,piru-signature,piru-time")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func TestCanonicalOrigin(t *testing.T) {
	for text, want := range map[string]string{
		"https://app.example.org":       "https://app.example.org",
		"HTTPS://App.Example.org:443":   "https://app.example.org",
		"https://app.example.org:8443":  "https://app.example.org:8443",
		"http://localhost:5173":         "http://localhost:5173",
		"http://127.0.0.1:80":           "http://127.0.0.1",
		"http://[::1]:5173":             "http://[::1]:5173",
		"https://[2001:DB8::1]":         "https://[2001:db8::1]",
		"http://[0:0:0:0:0:0:0:1]:5173": "http://[::1]:5173",
		"https://app.example.org:0443":  "https://app.example.org",
		"https://app.example.org:08443": "https://app.example.org:8443",
		"https://xn--e1afmkfd.example":  "https://xn--e1afmkfd.example",
		"https://3d.example.org":        "https://3d.example.org",
		"*":                             "*",
	} {
		if got, ok := CanonicalOrigin(text); !ok || got != want {
			t.Errorf("CanonicalOrigin(%q) = %q, %v, want %q", text, got, ok, want)
		}
	}
	for _, text := range []string{
		"", "app.example.org", "https://", "https://app.example.org/", "https://app.example.org/app",
		"https://app.example.org?x", "https://app.example.org?", "https://app.example.org#", "https://app.example.org#x",
		"https://user@app.example.org", "https://app.example.org:", "ftp://app.example.org", "null",
		"https://*.example.org", "https://приклад.example", "https://app.example.org https://b.example.org",
		"https://app.example.org.", "http://127.1", "http://0x7f.1", "http://example.123", "https://app.example.org:0",
		"https://app.example.org:70000", "http://[::ffff:127.0.0.1]", "http://[fe80::1%25en0]", "https://app%2eexample.org",
		"https://app..example.org",
	} {
		if got, ok := CanonicalOrigin(text); ok {
			t.Errorf("CanonicalOrigin(%q) = %q, want a refusal", text, got)
		}
	}
}

// A relay started without web origins answers a page as it answers anyone, with nothing a
// browser would take as leave to go on.
func TestNoWebOriginsByDefault(t *testing.T) {
	e := newEnv(t, nil)
	resp := preflight(t, e.srv.URL+"/v1/inbox", testOrigin)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("preflight at a relay with no web origins: %d, want 405", resp.StatusCode)
	}
	for _, name := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Headers", "Access-Control-Expose-Headers", "Vary"} {
		if got := resp.Header.Get(name); got != "" {
			t.Errorf("%s: %q, want none", name, got)
		}
	}
	if got := e.relay.stats.web.Load(); got != 0 {
		t.Errorf("web counted %d", got)
	}
}

// The whole of what a page needs: the preflight's leave, then a signed request whose answer
// names the origin and lets the page read the two headers it acts on.
func TestAllowedOrigin(t *testing.T) {
	e := newEnv(t, nil)
	relay, srv := webRelay(t, e, nil, testOrigin)

	resp := preflight(t, srv.URL+"/v1/inbox?wait=25", testOrigin)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("preflight: %d, want 204", resp.StatusCode)
	}
	for name, want := range map[string]string{
		"Access-Control-Allow-Origin":      testOrigin,
		"Access-Control-Allow-Methods":     "GET, POST, PUT, DELETE",
		"Access-Control-Allow-Headers":     "Piru-Key, Piru-Time, Piru-Nonce, Piru-Host, Piru-Signature, Content-Type",
		"Access-Control-Expose-Headers":    "Piru-Server-Time, Retry-After",
		"Access-Control-Max-Age":           "86400",
		"Vary":                             "Origin",
		"Access-Control-Allow-Credentials": "",
	} {
		if got := resp.Header.Get(name); got != want {
			t.Errorf("preflight %s: %q, want %q", name, got, want)
		}
	}

	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signed := signFor(e, key, "GET", "/v1/inbox", testHost)
	signed.headers.Set("Origin", testOrigin)
	req, _ := http.NewRequest(signed.method, srv.URL+signed.target, nil)
	req.Header = signed.headers
	got, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got.Body.Close()
	if got.StatusCode != http.StatusOK || got.Header.Get("Access-Control-Allow-Origin") != testOrigin ||
		got.Header.Get("Access-Control-Expose-Headers") != "Piru-Server-Time, Retry-After" {
		t.Fatalf("signed request from the page: %d, %v", got.StatusCode, got.Header)
	}

	// A refusal is readable too: the page needs the relay's clock to sign again.
	e.clock.Advance(-time.Hour)
	late := signFor(e, key, "GET", "/v1/inbox", testHost)
	e.clock.Advance(time.Hour)
	late.headers.Set("Origin", testOrigin)
	req, _ = http.NewRequest(late.method, srv.URL+late.target, nil)
	req.Header = late.headers
	refused, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	refused.Body.Close()
	if refused.StatusCode != http.StatusUnauthorized || refused.Header.Get(wire.HeaderServerTime) == "" ||
		refused.Header.Get("Access-Control-Allow-Origin") != testOrigin {
		t.Fatalf("a request signed an hour ago: %d, %v", refused.StatusCode, refused.Header)
	}
	if got := relay.stats.web.Load(); got != 3 {
		t.Errorf("web counted %d requests, want 3", got)
	}
}

// Another site's page gets no leave, and neither does a request that names no origin.
func TestOtherOriginsAreNotAllowed(t *testing.T) {
	e := newEnv(t, nil)
	relay, srv := webRelay(t, e, nil, testOrigin)
	for _, origin := range []string{"https://other.test", "https://app.test.evil.test", "http://app.test", "https://APP.test", "null"} {
		resp := preflight(t, srv.URL+"/v1/inbox", origin)
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("preflight from %s: %d, allow-origin %q", origin, resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
		}
	}
	// OPTIONS that is no preflight is a method the relay does not have, from an allowed origin too.
	req, _ := http.NewRequest(http.MethodOptions, srv.URL+"/v1/inbox", nil)
	req.Header.Set("Origin", testOrigin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("OPTIONS without a requested method: %d, want 405", resp.StatusCode)
	}
	// An app's request carries no Origin and gets no CORS header back.
	health, err := http.Get(srv.URL + "/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	health.Body.Close()
	if health.StatusCode != http.StatusOK || health.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("health without an origin: %d, allow-origin %q", health.StatusCode, health.Header.Get("Access-Control-Allow-Origin"))
	}
	if got := relay.stats.web.Load(); got != 1 {
		t.Errorf("web counted %d requests, want the one from the allowed origin", got)
	}
}

func TestAnyOrigin(t *testing.T) {
	e := newEnv(t, nil)
	_, srv := webRelay(t, e, nil, AnyOrigin)
	resp := preflight(t, srv.URL+"/v1/send", "https://anything.test")
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "*" || resp.Header.Get("Vary") != "" {
		t.Fatalf("preflight at a relay that allows every origin: %d, %v", resp.StatusCode, resp.Header)
	}
	if got := from(t, "GET", srv.URL+"/v1/health", "https://anything.test"); got.StatusCode != http.StatusOK ||
		got.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("health at a relay that allows every origin: %d, %v", got.StatusCode, got.Header)
	}
}

// from sends a request with no signature from a page at origin.
func from(t *testing.T, method, url, origin string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	req.Header.Set("Origin", origin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// A browser shows its page a refused preflight as a network failure, so an address over its
// limit still gets the preflight's leave, and the refusal comes on the request itself, where
// the page can read it and the time to wait.
func TestRateLimitIsReadableByThePage(t *testing.T) {
	e := newEnv(t, nil)
	_, srv := webRelay(t, e, func(l *Limits) { l.RequestsPerMinute, l.RequestBurst = 3, 3 }, testOrigin)
	for i := range 3 {
		if resp := from(t, "GET", srv.URL+"/v1/health", testOrigin); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: %d", i, resp.StatusCode)
		}
	}
	for i := range 5 {
		if resp := preflight(t, srv.URL+"/v1/inbox", testOrigin); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("preflight %d from an address over its limit: %d, want 204", i, resp.StatusCode)
		}
	}
	resp := from(t, "GET", srv.URL+"/v1/health", testOrigin)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "60" ||
		resp.Header.Get("Access-Control-Allow-Origin") != testOrigin ||
		resp.Header.Get("Access-Control-Expose-Headers") != "Piru-Server-Time, Retry-After" {
		t.Fatalf("the request over the limit: %d, %v", resp.StatusCode, resp.Header)
	}
}

// With several sites named, each answer names the one that asked. The answers the router makes
// itself, for a path or method the relay does not have, are readable too.
func TestEachOriginIsAnsweredByName(t *testing.T) {
	e := newEnv(t, nil)
	const second = "http://localhost:5173"
	_, srv := webRelay(t, e, nil, testOrigin, second)
	for _, origin := range []string{testOrigin, second} {
		if resp := preflight(t, srv.URL+"/v1/send", origin); resp.StatusCode != http.StatusNoContent ||
			resp.Header.Get("Access-Control-Allow-Origin") != origin {
			t.Errorf("preflight from %s: %d, allow-origin %q", origin, resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
		}
		if resp := from(t, "GET", srv.URL+"/v1/health", origin); resp.Header.Get("Access-Control-Allow-Origin") != origin {
			t.Errorf("health from %s: allow-origin %q", origin, resp.Header.Get("Access-Control-Allow-Origin"))
		}
	}
	for path, want := range map[string]int{"/v1/nothing": http.StatusNotFound, "/v1/health": http.StatusMethodNotAllowed} {
		method := "GET"
		if want == http.StatusMethodNotAllowed {
			method = "PATCH"
		}
		if resp := from(t, method, srv.URL+path, testOrigin); resp.StatusCode != want || resp.Header.Get("Access-Control-Allow-Origin") != testOrigin {
			t.Errorf("%s %s: %d, allow-origin %q, want %d readable", method, path, resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"), want)
		}
	}
}
