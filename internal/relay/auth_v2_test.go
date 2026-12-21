package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kageroumado/piru-relay/wire"
)

// signedRequest is one request as it travels: what a relay operator or anyone on the path could
// record and send again, to this relay or another.
type signedRequest struct {
	method, target string
	headers        http.Header
}

// signFor signs a bodyless request for host (auth v2), or without a host when host is "" (v1).
func signFor(e *env, key ed25519.PrivateKey, method, target, host string) signedRequest {
	ts := strconv.FormatInt(e.clock.Now().Unix(), 10)
	n := make([]byte, wire.NonceLen)
	_, _ = rand.Read(n)
	nonce := wire.Encode(n)
	h := http.Header{}
	msg := wire.SigningString(method, target, ts, nonce, nil)
	if host != "" {
		msg = wire.SigningStringV2(method, target, ts, nonce, host, nil)
		h.Set(wire.HeaderHost, host)
	}
	h.Set(wire.HeaderKey, wire.Encode(key.Public().(ed25519.PublicKey)))
	h.Set(wire.HeaderTime, ts)
	h.Set(wire.HeaderNonce, nonce)
	h.Set(wire.HeaderSignature, wire.Encode(ed25519.Sign(key, msg)))
	return signedRequest{method: method, target: target, headers: h}
}

// deliver sends r to the relay at url and returns the status and the body.
func deliver(t *testing.T, url string, r signedRequest) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(r.method, url+r.target, nil)
	req.Header = r.headers.Clone()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(body))
}

// second starts another relay on its own store with the same clock, as a different operator's
// relay would be: the same key has the same mailbox id there.
func second(t *testing.T, e *env, hosts []string, authV1 bool) *httptest.Server {
	t.Helper()
	other := newEnv(t, nil)
	r := New(Options{Store: other.store, Clock: e.clock, Limits: DefaultLimits(), Hosts: hosts, AuthV1: authV1})
	// Requests are signed "now", which has to fall after this relay's start and its margin.
	e.clock.Advance(10 * time.Second)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv
}

// A request signed for one relay is refused by every other, whatever Host it arrives under and
// whatever Piru-Host the sender puts on it afterwards.
func TestSignatureIsBoundToTheRelay(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	theirs := second(t, e, []string{"relay.other.test"}, false)

	if got, _ := deliver(t, e.srv.URL, signFor(e, key, "GET", "/v1/inbox", testHost)); got != http.StatusOK {
		t.Fatalf("a request signed for this relay: %d", got)
	}

	recorded := signFor(e, key, "DELETE", "/v1/mailbox", testHost)
	if got, body := deliver(t, theirs.URL, recorded); got != http.StatusUnauthorized || body != `{"error":"host"}` {
		t.Fatalf("replayed at another relay: %d %s, want 401 host", got, body)
	}
	renamed := signedRequest{method: recorded.method, target: recorded.target, headers: recorded.headers.Clone()}
	renamed.headers.Set(wire.HeaderHost, "relay.other.test")
	if got, body := deliver(t, theirs.URL, renamed); got != http.StatusUnauthorized || body != `{"error":"unauthorized"}` {
		t.Fatalf("replayed with Piru-Host rewritten: %d %s, want 401", got, body)
	}
	// The request line's Host is the replayer's to choose, and changes nothing.
	req, _ := http.NewRequest(recorded.method, theirs.URL+recorded.target, nil)
	req.Header = recorded.headers.Clone()
	req.Host = testHost
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed under the signed name as Host: %d, want 401", resp.StatusCode)
	}
	// The recording is still good where it was made for.
	if got, _ := deliver(t, e.srv.URL, recorded); got != http.StatusNoContent {
		t.Fatalf("the same request at its own relay: %d", got)
	}
}

// What v2 closes: a v1 signature names no relay, so one relay's recording works at another
// that accepts v1. A relay started without AuthV1 refuses it.
func TestV1SignatureTravelsBetweenRelays(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	accepting := second(t, e, nil, true)
	strict := second(t, e, []string{"relay.other.test"}, false)

	recorded := signFor(e, key, "DELETE", "/v1/mailbox", "")
	if got, _ := deliver(t, e.srv.URL, recorded); got != http.StatusNoContent {
		t.Fatalf("v1 at a relay that accepts it: %d", got)
	}
	if got, _ := deliver(t, accepting.URL, recorded); got != http.StatusNoContent {
		t.Fatalf("the v1 recording at another accepting relay: %d (v1 names no relay)", got)
	}
	if got, _ := deliver(t, strict.URL, recorded); got != http.StatusUnauthorized {
		t.Fatalf("the v1 recording at a relay without AuthV1: %d, want 401", got)
	}
	if got := e.relay.stats.authV1.Load(); got != 1 {
		t.Fatalf("auth_v1 counted %d accepted v1 requests, want 1", got)
	}
}

// The two signing strings cannot stand in for each other, and Piru-Host is there once.
func TestAuthVersionsDoNotMix(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)

	stripped := signFor(e, key, "GET", "/v1/inbox", testHost)
	stripped.headers.Del(wire.HeaderHost)
	if got, _ := deliver(t, e.srv.URL, stripped); got != http.StatusUnauthorized {
		t.Fatalf("a v2 signature sent as v1: %d, want 401", got)
	}
	added := signFor(e, key, "GET", "/v1/inbox", "")
	added.headers.Set(wire.HeaderHost, testHost)
	if got, _ := deliver(t, e.srv.URL, added); got != http.StatusUnauthorized {
		t.Fatalf("a v1 signature sent as v2: %d, want 401", got)
	}
	twice := signFor(e, key, "GET", "/v1/inbox", testHost)
	twice.headers.Add(wire.HeaderHost, testHost)
	if got, body := deliver(t, e.srv.URL, twice); got != http.StatusUnauthorized || body != `{"error":"host"}` {
		t.Fatalf("two Piru-Host headers: %d %s, want 401 host", got, body)
	}
	// The relay matches the canonical spelling and nothing else, even correctly signed.
	for _, name := range []string{"RELAY.TEST", "relay.test.", "relay.test:443", "relay.test:80"} {
		if got, body := deliver(t, e.srv.URL, signFor(e, key, "GET", "/v1/inbox", name)); got != http.StatusUnauthorized || body != `{"error":"host"}` {
			t.Fatalf("a request signed for %q: %d %s, want 401 host", name, got, body)
		}
	}
	empty := signFor(e, key, "GET", "/v1/inbox", testHost)
	empty.headers[wire.HeaderHost] = []string{""}
	if got, body := deliver(t, e.srv.URL, empty); got != http.StatusUnauthorized || body != `{"error":"host"}` {
		t.Fatalf("an empty Piru-Host: %d %s, want 401 host", got, body)
	}
}

// Health says which signatures a relay takes and under which names.
func TestHealthNamesTheRelay(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	health := func(url string) string {
		resp, err := http.Get(url + "/v1/health")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return strings.TrimSpace(buf.String())
	}
	named := second(t, e, []string{"relay.example.org", "relay.example.org:8443"}, false)
	if got, want := health(named.URL), `{"version":1,"release":"`+Release+`","auth":[2],"hosts":["relay.example.org","relay.example.org:8443"]}`; got != want {
		t.Errorf("health of a named relay: %s, want %s", got, want)
	}
	if got, _ := deliver(t, named.URL, signFor(e, key, "GET", "/v1/inbox", "relay.example.org:8443")); got != http.StatusOK {
		t.Errorf("a request signed for the relay's second name: %d", got)
	}
	unnamed := second(t, e, nil, true)
	if got, want := health(unnamed.URL), `{"version":1,"release":"`+Release+`","auth":[1]}`; got != want {
		t.Errorf("health of a relay without a name: %s, want %s", got, want)
	}
	if got, body := deliver(t, unnamed.URL, signFor(e, key, "GET", "/v1/inbox", testHost)); got != http.StatusUnauthorized || body != `{"error":"host"}` {
		t.Errorf("a v2 request at a relay without a name: %d %s, want 401 host", got, body)
	}
}

// A device signs for the address it dials: the reference client derives the name from its base
// URL, a relay started under that name accepts it, and a base URL without a name signs nothing.
func TestClientSignsForTheAddressItDials(t *testing.T) {
	e := newEnv(t, nil)
	c := e.device()
	c.Host = ""
	if host, err := c.SignedHost(); err != nil || "http://"+host != e.srv.URL {
		t.Fatalf("signed host %q, %v for %s", host, err, e.srv.URL)
	}
	// e's relay is named relay.test, so the dialed address is refused there...
	if _, err := c.Inbox(ctx, 0); status(err) != http.StatusUnauthorized {
		t.Fatalf("a request signed for the dialed address at a relay under another name: %v", err)
	}
	// ...and accepted by a relay started under the address its clients dial.
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.Handler = New(Options{
		Store: e.store, Clock: e.clock, Limits: DefaultLimits(), Hosts: []string{srv.Listener.Addr().String()},
	})
	srv.Start()
	t.Cleanup(srv.Close)
	e.clock.Advance(10 * time.Second)
	c.BaseURL, c.HTTP = srv.URL, srv.Client()
	if _, err := c.Inbox(ctx, 0); err != nil {
		t.Fatalf("a request signed for the dialed address at the relay of that name: %v", err)
	}

	for base, want := range map[string]string{
		"https://relay.example.org":      "relay.example.org",
		"https://Relay.Example.org:443/": "relay.example.org",
		"https://relay.example.org:8443": "relay.example.org:8443",
		"http://relay.lan":               "relay.lan:80",
		"http://relay.lan:8787":          "relay.lan:8787",
	} {
		c.BaseURL = base
		if got, err := c.SignedHost(); err != nil || got != want {
			t.Errorf("SignedHost of %s = %q, %v; want %q", base, got, err, want)
		}
	}
	for _, base := range []string{"relay.example.org", "https://[::1]:8787", "ftp://relay.example.org", ""} {
		c.BaseURL = base
		if got, err := c.SignedHost(); err == nil {
			t.Errorf("SignedHost of %q = %q, want an error", base, got)
		}
		if _, err := c.Inbox(ctx, 0); err == nil {
			t.Errorf("a request to %q was signed", base)
		}
	}
}
