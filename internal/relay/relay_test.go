package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kageroumado/piru-relay/client"
	"github.com/kageroumado/piru-relay/internal/store"
	"github.com/kageroumado/piru-relay/wire"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type recordingPusher struct {
	mu        sync.Mutex
	arrived   []string
	strangers []string
}

func (p *recordingPusher) Arrived(mbs ...string) {
	p.mu.Lock()
	p.arrived = append(p.arrived, mbs...)
	p.mu.Unlock()
}

func (p *recordingPusher) ArrivedFromStranger(mbs ...string) {
	p.mu.Lock()
	p.arrived = append(p.arrived, mbs...)
	p.strangers = append(p.strangers, mbs...)
	p.mu.Unlock()
}

func (p *recordingPusher) strangerList() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.strangers...)
}

func (p *recordingPusher) list() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.arrived...)
}

type env struct {
	t      *testing.T
	srv    *httptest.Server
	relay  *Server
	store  *store.Store
	clock  *fakeClock
	pusher *recordingPusher
}

// testHost is the name the tests' relay answers to. Devices sign for it (auth v2); requests
// signed by hand in these tests are v1 unless they say otherwise.
const testHost = "relay.test"

func newEnv(t *testing.T, tweak func(*Limits)) *env {
	return newEnvBehind(t, tweak, false)
}

// newEnvBehind is newEnv with the relay set to read client addresses from the header a reverse
// proxy would set (CF-Connecting-IP in these tests).
func newEnvBehind(t *testing.T, tweak func(*Limits), behind bool) *env {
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
	// The relay starts ten minutes before the tests' clock, so a request may be signed up to
	// ClockSkew in the past without falling before the process started.
	clock := &fakeClock{now: time.Unix(1_765_100_000-600, 0)}
	p := &recordingPusher{}
	header := ""
	if behind {
		header = "CF-Connecting-IP"
	}
	r := New(Options{Store: st, Clock: clock, Limits: lim, Pusher: p, ClientIPHeader: header, Hosts: []string{testHost}, AuthV1: true})
	clock.Advance(600 * time.Second)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, relay: r, store: st, clock: clock, pusher: p}
}

func (e *env) device() *client.Client {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	c := client.New(e.srv.URL, key)
	c.Host = testHost
	c.HTTP = e.srv.Client()
	c.Now = e.clock.Now
	return c
}

func (e *env) totals() store.Totals {
	tot, err := e.store.Totals()
	if err != nil {
		e.t.Fatal(err)
	}
	return tot
}

func blob(size int, fill byte) []byte { return bytes.Repeat([]byte{fill}, size) }

// seqID is the id of a mailbox's n-th item when every item arrives at the test clock's start
// time: the first is that time in microseconds, each next one is one more.
func seqID(n int) string { return fmt.Sprintf("%016d", int64(1_765_100_000)*1_000_000+int64(n-1)) }

func status(err error) int {
	var se *client.StatusError
	if errors.As(err, &se) {
		return se.Code
	}
	if err == nil {
		return 200
	}
	return -1
}

var ctx = context.Background()

// rawRequest builds a request and signs it by hand so tests can break one part at a time.
type rawRequest struct {
	method, target string
	body           []byte
	key            ed25519.PrivateKey
	pub            []byte // sent as Piru-Key; defaults to key's public key
	context        string // defaults to wire.AuthContext
	signedBody     []byte // the body the signature covers; defaults to body
	signedMethod   string // the method the signature covers; defaults to method
	signedTS       string // the time the signature covers; defaults to ts
	signedNonce    string // the nonce the signature covers; defaults to nonce
	ts             string
	nonce          string
}

func (e *env) send(r rawRequest) *http.Response {
	e.t.Helper()
	if r.pub == nil {
		r.pub = r.key.Public().(ed25519.PublicKey)
	}
	if r.ts == "" {
		r.ts = strconv.FormatInt(e.clock.Now().Unix(), 10)
	}
	if r.nonce == "" {
		n := make([]byte, 16)
		_, _ = rand.Read(n)
		r.nonce = wire.Encode(n)
	}
	if r.signedBody == nil {
		r.signedBody = r.body
	}
	signed := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	msg := wire.SigningString(signed(r.signedMethod, r.method), r.target, signed(r.signedTS, r.ts),
		signed(r.signedNonce, r.nonce), r.signedBody)
	if r.context != "" {
		msg = append([]byte(r.context), msg[len(wire.AuthContext):]...)
	}
	req, _ := http.NewRequest(r.method, e.srv.URL+r.target, bytes.NewReader(r.body))
	req.Header.Set(wire.HeaderKey, wire.Encode(r.pub))
	req.Header.Set(wire.HeaderTime, r.ts)
	req.Header.Set(wire.HeaderNonce, r.nonce)
	req.Header.Set(wire.HeaderSignature, wire.Encode(ed25519.Sign(r.key, msg)))
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func TestSignatureVerification(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	body := []byte(`{"ids":["0000000000000001"]}`)
	base := rawRequest{method: "POST", target: "/v1/ack", body: body, key: key}

	if got := e.send(base).StatusCode; got != http.StatusNoContent {
		t.Fatalf("valid request: %d", got)
	}

	cases := map[string]func(r *rawRequest){
		"wrong context":    func(r *rawRequest) { r.context = "glass.kagerou.piru.sync.batch.v1" },
		"wrong body hash":  func(r *rawRequest) { r.signedBody = []byte(`{"ids":[]}`) },
		"other method":     func(r *rawRequest) { r.signedMethod = "PUT" },
		"other time":       func(r *rawRequest) { r.signedTS = strconv.FormatInt(e.clock.Now().Unix()-1, 10) },
		"other nonce":      func(r *rawRequest) { r.signedNonce = wire.Encode(make([]byte, 16)) },
		"stale time":       func(r *rawRequest) { r.ts = strconv.FormatInt(e.clock.Now().Unix()-301, 10) },
		"future time":      func(r *rawRequest) { r.ts = strconv.FormatInt(e.clock.Now().Unix()+301, 10) },
		"padded time":      func(r *rawRequest) { r.ts = "0" + strconv.FormatInt(e.clock.Now().Unix(), 10) },
		"wrong key length": func(r *rawRequest) { r.pub = r.key.Public().(ed25519.PublicKey)[:31] },
		"other key": func(r *rawRequest) {
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			r.pub = other.Public().(ed25519.PublicKey)
		},
		"short nonce": func(r *rawRequest) { r.nonce = wire.Encode(make([]byte, 15)) },
	}
	for name, mutate := range cases {
		r := base
		mutate(&r)
		if got := e.send(r).StatusCode; got != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, got)
		}
	}

	// Signed for one target, sent to another.
	if got := e.sendMismatchedTarget(rawRequest{method: "POST", target: "/v1/ack?x=1", body: body, key: key}, "/v1/ack").StatusCode; got != http.StatusUnauthorized {
		t.Errorf("signed target differs from sent target: %d, want 401", got)
	}

	// Within the window on both sides is fine.
	r := base
	r.ts = strconv.FormatInt(e.clock.Now().Unix()-300, 10)
	if got := e.send(r).StatusCode; got != http.StatusNoContent {
		t.Errorf("time 300 s old: %d", got)
	}

	// A replayed nonce is refused while its signed time is in the window.
	r = base
	r.nonce = wire.Encode([]byte("0123456789abcdef"))
	if got := e.send(r).StatusCode; got != http.StatusNoContent {
		t.Fatalf("first use of nonce: %d", got)
	}
	if got := e.send(r).StatusCode; got != http.StatusUnauthorized {
		t.Errorf("replayed nonce: %d, want 401", got)
	}
	e.clock.Advance(601 * time.Second)
	e.relay.Sweep()
	r.ts = ""
	if got := e.send(r).StatusCode; got != http.StatusNoContent {
		t.Errorf("nonce after 600 s: %d", got)
	}

	// Missing headers.
	req, _ := http.NewRequest("GET", e.srv.URL+"/v1/inbox", nil)
	resp, _ := e.srv.Client().Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unsigned request: %d", resp.StatusCode)
	}

	// Health needs no signature.
	resp, _ = e.srv.Client().Get(e.srv.URL + "/v1/health")
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || strings.TrimSpace(buf.String()) != `{"version":1,"release":"`+Release+`","auth":[1,2],"hosts":["relay.test"]}` {
		t.Errorf("health: %d %s", resp.StatusCode, buf.String())
	}
}

// sendMismatchedTarget signs r for r.target but sends it to target.
func (e *env) sendMismatchedTarget(r rawRequest, target string) *http.Response {
	ts := strconv.FormatInt(e.clock.Now().Unix(), 10)
	n := make([]byte, 16)
	_, _ = rand.Read(n)
	nonce := wire.Encode(n)
	msg := wire.SigningString(r.method, r.target, ts, nonce, r.body)
	req, _ := http.NewRequest(r.method, e.srv.URL+target, bytes.NewReader(r.body))
	req.Header.Set(wire.HeaderKey, wire.Encode(r.key.Public().(ed25519.PublicKey)))
	req.Header.Set(wire.HeaderTime, ts)
	req.Header.Set(wire.HeaderNonce, nonce)
	req.Header.Set(wire.HeaderSignature, wire.Encode(ed25519.Sign(r.key, msg)))
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func TestSendInboxAckRoundTrip(t *testing.T) {
	e := newEnv(t, nil)
	a, b, c := e.device(), e.device(), e.device()

	if err := a.Send(ctx, []string{b.Mailbox(), c.Mailbox()}, blob(1024, 7)); err != nil {
		t.Fatal(err)
	}
	id := seqID(1) // each recipient's first item: the arrival time in microseconds
	if tot := e.totals(); tot.Blobs != 1 || tot.Items != 2 {
		t.Fatalf("fan-out stored %d blobs and %d items, want 1 and 2", tot.Blobs, tot.Items)
	}

	for _, d := range []*client.Client{b, c} {
		items, err := d.Inbox(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 1 || items[0].ID != id || items[0].From != a.Mailbox() || !bytes.Equal(items[0].Blob, blob(1024, 7)) {
			t.Fatalf("inbox = %+v", items)
		}
	}
	if items, _ := a.Inbox(ctx, 0); len(items) != 0 {
		t.Fatal("the sender received its own send")
	}

	if err := b.Ack(ctx, id); err != nil {
		t.Fatal(err)
	}
	if items, _ := b.Inbox(ctx, 0); len(items) != 0 {
		t.Fatal("ack did not delete for b")
	}
	if items, _ := c.Inbox(ctx, 0); len(items) != 1 {
		t.Fatal("b's ack deleted c's item")
	}
	if tot := e.totals(); tot.Blobs != 1 {
		t.Fatalf("blob deleted while c still holds an item")
	}
	// An ack from a mailbox that does not hold the item changes nothing.
	if err := a.Ack(ctx, id); err != nil {
		t.Fatal(err)
	}
	if items, _ := c.Inbox(ctx, 0); len(items) != 1 {
		t.Fatal("a's ack deleted c's item")
	}
	if err := c.Ack(ctx, id); err != nil {
		t.Fatal(err)
	}
	if tot := e.totals(); tot.Blobs != 0 || tot.Items != 0 || tot.ChargedBytes != 0 {
		t.Fatalf("after the last ack: %+v", tot)
	}

	// Oldest first, continuing b's sequence after the acknowledged item 1.
	for i := range 3 {
		if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, byte(i))); err != nil {
			t.Fatal(err)
		}
	}
	items, _ := b.Inbox(ctx, 0)
	for i, it := range items {
		if it.ID != seqID(i+2) || it.Blob[0] != byte(i) {
			t.Fatalf("inbox order %d: %s, want %s", i, it.ID, seqID(i+2))
		}
	}

	// Pushes went to every recipient with no long-poll waiting.
	if got := e.pusher.list(); len(got) != 5 {
		t.Fatalf("pusher saw %d arrivals, want 5", len(got))
	}
}

func TestInboxPage(t *testing.T) {
	e := newEnv(t, nil)
	a, b := e.device(), e.device()
	for range 5 {
		if err := a.Send(ctx, []string{b.Mailbox()}, blob(1<<20, 1)); err != nil {
			t.Fatal(err)
		}
	}
	items, err := b.Inbox(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 4 {
		t.Fatalf("a page of 1 MiB blobs held %d items, want 4 (4 MiB)", len(items))
	}
	for range 70 {
		if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
			t.Fatal(err)
		}
	}
	ids := make([]string, len(items))
	for i, it := range items {
		ids[i] = it.ID
	}
	_ = b.Ack(ctx, ids...)
	items, _ = b.Inbox(ctx, 0)
	_ = b.Ack(ctx, items[0].ID)
	items, _ = b.Inbox(ctx, 0)
	if len(items) != 64 {
		t.Fatalf("page held %d items, want 64", len(items))
	}
}

func TestSendLimits(t *testing.T) {
	e := newEnv(t, nil)
	a, b := e.device(), e.device()
	to := []string{b.Mailbox()}

	for _, n := range wire.BlobBuckets {
		if err := a.Send(ctx, to, blob(n, 2)); err != nil {
			t.Fatalf("bucket %d refused: %v", n, err)
		}
	}
	for _, n := range []int{1, 1000, 1025, 5000} {
		if err := a.Send(ctx, to, blob(n, 2)); status(err) != http.StatusBadRequest {
			t.Errorf("non-bucket %d: %v, want 400", n, err)
		}
	}
	if err := a.Send(ctx, to, blob(1<<20+1024, 2)); status(err) != http.StatusRequestEntityTooLarge {
		t.Errorf("1 MiB + 1 KiB: %v, want 413", err)
	}
	if err := a.Send(ctx, to, blob(2<<20, 2)); status(err) != http.StatusRequestEntityTooLarge {
		t.Errorf("2 MiB: %v, want 413", err)
	}

	var many []string
	for range 33 {
		many = append(many, e.device().Mailbox())
	}
	if err := a.Send(ctx, many[:32], blob(1024, 3)); err != nil {
		t.Errorf("32 recipients refused: %v", err)
	}
	if err := a.Send(ctx, many, blob(1024, 3)); status(err) != http.StatusBadRequest {
		t.Errorf("33 recipients: %v, want 400", err)
	}
	if err := a.Send(ctx, []string{b.Mailbox(), b.Mailbox()}, blob(1024, 3)); status(err) != http.StatusBadRequest {
		t.Errorf("duplicate recipient: %v, want 400", err)
	}
	if err := a.Send(ctx, []string{"not-a-mailbox"}, blob(1024, 3)); status(err) != http.StatusBadRequest {
		t.Errorf("malformed recipient: %v, want 400", err)
	}
	if err := a.Send(ctx, nil, blob(1024, 3)); status(err) != http.StatusBadRequest {
		t.Errorf("no recipients: %v, want 400", err)
	}
}

func TestMailboxCaps(t *testing.T) {
	e := newEnv(t, func(l *Limits) { l.MailboxMaxItems = 2; l.MailboxMaxBytes = 8 << 10 })
	a, b, c := e.device(), e.device(), e.device()

	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	// b is full and c is not: c takes the item and the answer names b.
	pushes := len(e.pusher.list())
	full, err := a.SendFull(ctx, []string{c.Mailbox(), b.Mailbox()}, blob(1024, 1))
	if err != nil || len(full) != 1 || full[0] != b.Mailbox() {
		t.Fatalf("send to one full and one open mailbox: full %v, %v", full, err)
	}
	if items, _ := c.Inbox(ctx, 0); len(items) != 1 {
		t.Fatal("the recipient with room did not get the item")
	}
	if items, _ := b.Inbox(ctx, 0); len(items) != 2 {
		t.Fatal("the full recipient got a third item")
	}
	for _, p := range e.pusher.list()[pushes:] {
		if p == b.Mailbox() {
			t.Fatal("pushed to the full recipient")
		}
	}
	// Every recipient full: 507, naming nobody.
	err = a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1))
	if status(err) != http.StatusInsufficientStorage {
		t.Fatalf("send to a full mailbox: %v, want 507", err)
	}
	if strings.Contains(err.Error(), b.Mailbox()) {
		t.Errorf("507 body names a mailbox: %v", err)
	}
	items, _ := c.Inbox(ctx, 0)
	_ = c.Ack(ctx, items[0].ID)

	// Bytes: 4 KiB fits under 8 KiB, a second 4 KiB plus the 1 KiB waiting does not.
	if err := a.Send(ctx, []string{c.Mailbox()}, blob(4<<10, 1)); err != nil {
		t.Fatal(err)
	}
	if err := a.Send(ctx, []string{c.Mailbox()}, blob(4<<10, 1)); err != nil {
		t.Fatalf("8 KiB exactly: %v", err)
	}
	e2 := newEnv(t, func(l *Limits) { l.MailboxMaxBytes = 6 << 10 })
	x, y := e2.device(), e2.device()
	if err := x.Send(ctx, []string{y.Mailbox()}, blob(4<<10, 1)); err != nil {
		t.Fatal(err)
	}
	if err := x.Send(ctx, []string{y.Mailbox()}, blob(4<<10, 1)); status(err) != http.StatusInsufficientStorage {
		t.Fatalf("over the byte cap: %v, want 507", err)
	}

	// Acknowledging makes room again.
	items, _ = b.Inbox(ctx, 0)
	_ = b.Ack(ctx, items[0].ID)
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatalf("after ack: %v", err)
	}
}

func TestRateLimits(t *testing.T) {
	e := newEnv(t, func(l *Limits) { l.SendsPerMinute = 3; l.RequestsPerMinute = 10 })
	a, b := e.device(), e.device()
	for i := range 3 {
		if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); status(err) != http.StatusTooManyRequests {
		t.Fatalf("4th send in a minute: %v, want 429", err)
	}
	// The per-IP send limit also holds for a second mailbox from the same address.
	if err := b.Send(ctx, []string{a.Mailbox()}, blob(1024, 1)); status(err) != http.StatusTooManyRequests {
		t.Fatalf("send from a second mailbox on the same IP: %v, want 429", err)
	}
	e.clock.Advance(time.Minute)
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatalf("after a minute: %v", err)
	}

	// Requests: the IP budget of 10 is shared by every request, health included.
	e.clock.Advance(time.Minute)
	var limited bool
	for range 11 {
		if _, err := b.Inbox(ctx, 0); status(err) == http.StatusTooManyRequests {
			limited = true
		}
	}
	if !limited {
		t.Fatal("11 requests in a minute were never limited")
	}
}

func TestExpiry(t *testing.T) {
	e := newEnv(t, nil)
	a, b, c := e.device(), e.device(), e.device()
	// b has made a request, so its items keep the full ItemTTL.
	if _, err := b.Inbox(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPush(ctx, "apns", strings.Repeat("ab", 32), false); err != nil {
		t.Fatal(err)
	}

	e.clock.Advance(30*24*time.Hour - time.Second)
	if _, err := e.relay.Sweep(); err != nil {
		t.Fatal(err)
	}
	if tot := e.totals(); tot.Items != 1 {
		t.Fatal("item expired before 30 days")
	}
	e.clock.Advance(time.Second)
	if _, err := e.relay.Sweep(); err != nil {
		t.Fatal(err)
	}
	if tot := e.totals(); tot.Items != 0 || tot.Blobs != 0 {
		t.Fatalf("after 30 days: %+v", tot)
	}

	// a and b were last used 30 days ago, c too; keep a alive, let 90 days pass for the rest.
	e.clock.Advance(59 * 24 * time.Hour)
	if _, err := a.Inbox(ctx, 0); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(24 * time.Hour)
	e.relay.Sweep()
	tot := e.totals()
	if tot.Mailboxes != 1 {
		t.Fatalf("%d mailboxes after the idle period, want 1", tot.Mailboxes)
	}
	if _, ok, _ := e.store.Push(c.Mailbox()); ok {
		t.Fatal("idle mailbox kept its push token")
	}
	if _, ok, _ := e.store.Push(a.Mailbox()); ok {
		t.Fatal("unexpected push token")
	}
}

func TestPushRegistration(t *testing.T) {
	e := newEnv(t, nil)
	a := e.device()
	tok := strings.Repeat("0f", 32)
	if err := a.SetPush(ctx, "apns", tok, true); err != nil {
		t.Fatal(err)
	}
	got, ok, _ := e.store.Push(a.Mailbox())
	if !ok || got.Platform != "apns" || got.Token != tok || !got.Sandbox {
		t.Fatalf("stored %+v", got)
	}
	if err := a.SetPush(ctx, "webpush", tok, false); status(err) != http.StatusBadRequest {
		t.Errorf("unknown platform: %v", err)
	}
	if err := a.SetPush(ctx, "apns", "../../etc", false); status(err) != http.StatusBadRequest {
		t.Errorf("malformed token: %v", err)
	}
	if err := a.ClearPush(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := e.store.Push(a.Mailbox()); ok {
		t.Fatal("DELETE /v1/push kept the token")
	}
}

func TestDeleteMailbox(t *testing.T) {
	e := newEnv(t, nil)
	a, b := e.device(), e.device()
	_ = a.Send(ctx, []string{b.Mailbox(), a.Mailbox()}, blob(1024, 1))
	_ = b.SetPush(ctx, "fcm", "abc:DEF-ghi_0123456789", false)
	if err := b.DeleteMailbox(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := e.store.Push(b.Mailbox()); ok {
		t.Fatal("push token survived mailbox deletion")
	}
	tot := e.totals()
	if tot.Items != 1 || tot.Blobs != 1 || tot.Mailboxes != 1 {
		t.Fatalf("after deleting b: %+v (a's own item must stay)", tot)
	}
}

func TestLongPollReturnsOnArrival(t *testing.T) {
	e := newEnv(t, nil)
	a, b := e.device(), e.device()

	start := time.Now()
	done := make(chan []client.Item, 1)
	go func() {
		items, err := b.Inbox(ctx, 25)
		if err != nil {
			t.Error(err)
		}
		done <- items
	}()
	time.Sleep(200 * time.Millisecond)
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 9)); err != nil {
		t.Fatal(err)
	}
	select {
	case items := <-done:
		if len(items) != 1 {
			t.Fatalf("long-poll returned %d items", len(items))
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("long-poll did not return early")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("long-poll never returned")
	}
	if len(e.pusher.list()) != 0 {
		t.Fatal("pushed to a mailbox whose long-poll took the item")
	}

	// With nothing arriving, wait=1 returns empty after about a second.
	start = time.Now()
	items, err := a.Inbox(ctx, 1)
	if err != nil || len(items) != 0 || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("empty long-poll: %v items, %v, after %v", len(items), err, time.Since(start))
	}
	for _, q := range []string{"?wait=26", "?wait=-1", "?wait=x", "?wait=1&wait=2", "?other=1"} {
		if err := a.Do(ctx, "GET", "/v1/inbox"+q, nil, nil); status(err) != http.StatusBadRequest {
			t.Errorf("inbox%s: %v, want 400", q, err)
		}
	}
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func slotFor(code string) string {
	return wire.Encode(sha256Sum([]byte("glass.kagerou.piru.sync.join.slot.v1\n" + code)))
}

func TestJoinSlotLifecycle(t *testing.T) {
	e := newEnv(t, func(l *Limits) { l.JoinLookupsPerMinute = 1000 })
	oldDev, newDev, third := e.device(), e.device(), e.device()
	slot := slotFor("4 amber otter fig")

	// The old device waits for the new device's commit.
	got := make(chan []client.JoinMsg, 1)
	go func() {
		msgs, err := oldDev.JoinRead(ctx, slot, 0, 25)
		if err != nil {
			t.Error(err)
		}
		got <- msgs
	}()
	time.Sleep(100 * time.Millisecond)
	if err := newDev.JoinPost(ctx, slot, []byte("commit")); err != nil {
		t.Fatal(err)
	}
	msgs := <-got
	if len(msgs) != 1 || msgs[0].N != 1 || msgs[0].From != newDev.Mailbox() || string(msgs[0].Msg) != "commit" {
		t.Fatalf("old device read %+v", msgs)
	}
	if err := oldDev.JoinPost(ctx, slot, []byte("old keys")); err != nil {
		t.Fatal(err)
	}
	if err := newDev.JoinPost(ctx, slot, []byte("opening")); err != nil {
		t.Fatal(err)
	}
	msgs, _ = newDev.JoinRead(ctx, slot, 1, 0)
	if len(msgs) != 2 || msgs[0].N != 2 || msgs[0].From != oldDev.Mailbox() || msgs[1].N != 3 {
		t.Fatalf("after=1 read %+v", msgs)
	}

	if err := third.JoinPost(ctx, slot, []byte("intruder")); status(err) != http.StatusConflict {
		t.Fatalf("third sender: %v, want 409", err)
	}

	// Fill to 8 messages; the 9th is refused.
	for i := 4; i <= 8; i++ {
		if err := oldDev.JoinPost(ctx, slot, []byte("m")); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
	}
	if err := newDev.JoinPost(ctx, slot, []byte("ninth")); status(err) != http.StatusConflict {
		t.Fatalf("9th message: %v, want 409", err)
	}

	// DELETE spends: no more posts or reads, and the code cannot be reused within its TTL.
	if err := oldDev.JoinSpend(ctx, slot); err != nil {
		t.Fatal(err)
	}
	if err := newDev.JoinPost(ctx, slot, []byte("again")); status(err) != http.StatusConflict {
		t.Fatalf("post after spend: %v, want 409", err)
	}
	if _, err := newDev.JoinRead(ctx, slot, 0, 0); status(err) != http.StatusConflict {
		t.Fatalf("read after spend: %v, want 409", err)
	}
	e.clock.Advance(9 * time.Minute)
	e.relay.Sweep()
	if err := third.JoinPost(ctx, slot, []byte("reuse")); status(err) != http.StatusConflict {
		t.Fatalf("reuse of a spent code: %v, want 409", err)
	}

	// Expiry: 10 minutes after the first message the slot refuses everything.
	slot2 := slotFor("17 lemon harbor kite")
	if err := newDev.JoinPost(ctx, slot2, []byte("commit")); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(10 * time.Minute)
	if err := oldDev.JoinPost(ctx, slot2, []byte("late")); status(err) != http.StatusConflict {
		t.Fatalf("post after expiry: %v, want 409", err)
	}
	if _, err := oldDev.JoinRead(ctx, slot2, 0, 0); status(err) != http.StatusConflict {
		t.Fatalf("read after expiry: %v, want 409", err)
	}
	e.relay.Sweep()
	if tot := e.totals(); tot.JoinSlots == 0 {
		t.Fatal("expired slot's tombstone was dropped at once")
	}
	e.clock.Advance(10 * time.Minute)
	e.relay.Sweep()
	if tot := e.totals(); tot.JoinSlots != 0 {
		t.Fatalf("%d slot tombstones left after their grace", tot.JoinSlots)
	}

	// Spending a slot nobody opened closes it too.
	slot3 := slotFor("3 fig otter amber")
	if err := oldDev.JoinSpend(ctx, slot3); err != nil {
		t.Fatal(err)
	}
	if err := newDev.JoinPost(ctx, slot3, []byte("commit")); status(err) != http.StatusConflict {
		t.Fatalf("post to a cancelled code: %v, want 409", err)
	}

	// A spend wakes a waiting reader with 409.
	slot4 := slotFor("9 kite lemon harbor")
	errc := make(chan error, 1)
	go func() {
		_, err := oldDev.JoinRead(ctx, slot4, 0, 25)
		errc <- err
	}()
	time.Sleep(100 * time.Millisecond)
	_ = newDev.JoinSpend(ctx, slot4)
	select {
	case err := <-errc:
		if status(err) != http.StatusConflict {
			t.Fatalf("waiting reader got %v, want 409", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("spend did not wake the waiting reader")
	}

	if err := newDev.Do(ctx, "POST", "/v1/join/short", map[string]string{"msg": "AA"}, nil); status(err) != http.StatusBadRequest {
		t.Errorf("malformed slot: %v", err)
	}
	big := make([]byte, 16<<10+1)
	if err := newDev.JoinPost(ctx, slotFor("1 a b c"), big); status(err) != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized join msg: %v", err)
	}
}

func TestClientIPHeader(t *testing.T) {
	s := &Server{ipHeader: "CF-Connecting-IP"}
	r := httptest.NewRequest("GET", "/v1/health", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("CF-Connecting-IP", "2001:db8:1:2:3:4:5:6")
	if got := s.clientKeys(r); got != (ipKeys{narrow: "2001:db8:1::/48", wide: "2001:db8::/40"}) {
		t.Errorf("behind a proxy: %+v", got)
	}
	s.ipHeader = ""
	if got := s.clientKeys(r); got != (ipKeys{narrow: "127.0.0.1", wide: "127.0.0.0/24"}) {
		t.Errorf("direct: %+v (the header must be ignored)", got)
	}

	// A list header: the last entry is the one the nearest proxy wrote, whatever the client
	// put before it, on one line or several.
	s.ipHeader = "X-Forwarded-For"
	r.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.7")
	if got := s.clientKeys(r); got.narrow != "198.51.100.7" {
		t.Errorf("list header: %+v", got)
	}
	r.Header.Add("X-Forwarded-For", "192.0.2.44")
	if got := s.clientKeys(r); got.narrow != "192.0.2.44" {
		t.Errorf("two header lines: %+v", got)
	}
	r.Header.Set("X-Forwarded-For", "not an address")
	if got := s.clientKeys(r); got.narrow != "127.0.0.1" {
		t.Errorf("unreadable header: %+v (the socket peer is the caller)", got)
	}
	if _, ok := s.headerAddr(r); ok {
		t.Error("an unreadable header was read as an address")
	}
}

// tripwire is a request body that records every read and fails past its first byte.
type tripwire struct {
	mu    sync.Mutex
	reads int
}

func (tw *tripwire) Read(p []byte) (int, error) {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	tw.reads++
	if tw.reads > 1 || len(p) == 0 {
		return 0, errors.New("tripwire: body read past its first byte")
	}
	p[0] = '{'
	return 1, nil
}

func (tw *tripwire) Close() error { return nil }

func (tw *tripwire) count() int {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	return tw.reads
}

func TestRefusedBeforeBodyIsRead(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signedHeaders := func(r *http.Request, ts int64) {
		n := make([]byte, 16)
		_, _ = rand.Read(n)
		r.Header.Set(wire.HeaderKey, wire.Encode(key.Public().(ed25519.PublicKey)))
		r.Header.Set(wire.HeaderTime, strconv.FormatInt(ts, 10))
		r.Header.Set(wire.HeaderNonce, wire.Encode(n))
		r.Header.Set(wire.HeaderSignature, wire.Encode(make([]byte, 64)))
	}
	now := e.clock.Now().Unix()
	cases := []struct {
		name    string
		length  int64
		headers func(*http.Request)
		want    int
	}{
		{"unsigned and oversized", 2 << 20, func(*http.Request) {}, http.StatusUnauthorized},
		{"unsigned, small", 100, func(*http.Request) {}, http.StatusUnauthorized},
		{"malformed key", 100, func(r *http.Request) { signedHeaders(r, now); r.Header.Set(wire.HeaderKey, "AAAA") }, http.StatusUnauthorized},
		{"stale time", 100, func(r *http.Request) { signedHeaders(r, now-301) }, http.StatusUnauthorized},
		{"length over the send cap", 2 << 20, func(r *http.Request) { signedHeaders(r, now) }, http.StatusRequestEntityTooLarge},
	}
	for _, c := range cases {
		tw := &tripwire{}
		req := httptest.NewRequest("POST", "/v1/send", tw)
		req.ContentLength = c.length
		c.headers(req)
		rec := httptest.NewRecorder()
		e.relay.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, rec.Code, c.want)
		}
		if tw.count() != 0 {
			t.Errorf("%s: the body was read before the request was refused", c.name)
		}
		if rec.Header().Get("Connection") != "close" {
			t.Errorf("%s: connection left open for net/http to drain the body", c.name)
		}
	}

	// Control: headers that pass every early check lead to the body being read.
	tw := &tripwire{}
	req := httptest.NewRequest("POST", "/v1/send", tw)
	req.ContentLength = 100
	signedHeaders(req, now)
	e.relay.ServeHTTP(httptest.NewRecorder(), req)
	if tw.count() == 0 {
		t.Fatal("control: a well-formed request never read its body, so the tripwire proves nothing")
	}
}

func TestReplayOfFutureSignedRequest(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signedAt := e.clock.Now().Unix() + 2
	r := rawRequest{method: "POST", target: "/v1/ack", body: []byte(`{"ids":["0000000000000001"]}`), key: key,
		ts: strconv.FormatInt(signedAt, 10), nonce: wire.Encode([]byte("future-nonce-016"))}
	if got := e.send(r).StatusCode; got != http.StatusNoContent {
		t.Fatalf("request signed 2 s ahead: %d", got)
	}
	// 302 s later the signed time is 300 s behind: still inside the window, so only the nonce
	// cache stands between the replay and the handler.
	e.clock.Advance(302 * time.Second)
	e.relay.Sweep()
	if got := e.send(r).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("replay at the last second of the window: %d, want 401", got)
	}
	e.clock.Advance(time.Second)
	e.relay.Sweep()
	if got := e.send(r).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("replay past the window: %d, want 401 from the time check", got)
	}
	// The entry is held through its last second (signed time + 301 s) and dropped after it.
	e.clock.Advance(time.Second)
	e.relay.Sweep()
	if n := e.relay.nonces.size(); n != 0 {
		t.Fatalf("%d nonces kept past their window", n)
	}
}

func TestNonceFloodCannotBlockOthers(t *testing.T) {
	e := newEnv(t, func(l *Limits) { l.NonceMailboxMax = 5; l.NonceCacheMax = 8 })
	flooder, other, third := e.device(), e.device(), e.device()
	for i := range 5 {
		if _, err := flooder.Inbox(ctx, 0); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if _, err := flooder.Inbox(ctx, 0); status(err) != http.StatusTooManyRequests {
		t.Fatalf("flooder past its nonce share: %v, want 429", err)
	}
	for i := range 3 {
		if _, err := other.Inbox(ctx, 0); err != nil {
			t.Fatalf("other mailbox, request %d: %v", i, err)
		}
	}
	// The cache is now full of live nonces (8), all from one prefix. None is evicted, since
	// that would reopen its replay: that prefix is over its share and gets 429.
	if _, err := third.Inbox(ctx, 0); status(err) != http.StatusTooManyRequests {
		t.Fatalf("same prefix with the cache full of live nonces: %v, want 429", err)
	}
	if n := e.relay.nonces.size(); n != 8 {
		t.Fatalf("cache holds %d nonces, want its cap of 8", n)
	}
	e.clock.Advance(302 * time.Second)
	if _, err := third.Inbox(ctx, 0); err != nil {
		t.Fatalf("after the entries expired: %v", err)
	}
}

// slowBody is a request body whose arrival takes delay on the fake clock.
type slowBody struct {
	r     io.Reader
	clock *fakeClock
	delay time.Duration
	once  sync.Once
}

func (b *slowBody) Read(p []byte) (int, error) {
	b.once.Do(func() { b.clock.Advance(b.delay) })
	return b.r.Read(p)
}

func (b *slowBody) Close() error { return nil }

func TestSlowBodyReplayIsRefused(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	body := []byte(`{"ids":["0000000000000001"]}`)
	ts := e.clock.Now().Unix()
	tsText := strconv.FormatInt(ts, 10)
	nonce := wire.Encode([]byte("slow-body-nonce!"))
	sig := wire.Encode(ed25519.Sign(key, wire.SigningString("POST", "/v1/ack", tsText, nonce, body)))
	request := func(delay time.Duration) int {
		req := httptest.NewRequest("POST", "/v1/ack", &slowBody{r: bytes.NewReader(body), clock: e.clock, delay: delay})
		req.ContentLength = int64(len(body))
		req.Header.Set(wire.HeaderKey, wire.Encode(key.Public().(ed25519.PublicKey)))
		req.Header.Set(wire.HeaderTime, tsText)
		req.Header.Set(wire.HeaderNonce, nonce)
		req.Header.Set(wire.HeaderSignature, sig)
		rec := httptest.NewRecorder()
		e.relay.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := request(0); got != http.StatusNoContent {
		t.Fatalf("original: %d", got)
	}
	// The replay's headers arrive at ts+299 and pass the time check; its body finishes at
	// ts+302, after the original nonce (held through ts+301) has expired.
	e.clock.Advance(299 * time.Second)
	if got := request(3 * time.Second); got != http.StatusUnauthorized {
		t.Fatalf("slow-body replay: %d, want 401", got)
	}
}

func TestFailedRequestsCountAgainstTheIP(t *testing.T) {
	e := newEnv(t, func(l *Limits) { l.RequestsPerMinute = 5 })
	for range 5 {
		resp, _ := e.srv.Client().Get(e.srv.URL + "/v1/inbox")
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unsigned request: %d", resp.StatusCode)
		}
	}
	if _, err := e.device().Inbox(ctx, 0); status(err) != http.StatusTooManyRequests {
		t.Fatalf("signed request after 5 failures from the IP: %v, want 429", err)
	}
}

func TestJoinSeats(t *testing.T) {
	e := newEnv(t, nil)
	oldDev, newDev, third := e.device(), e.device(), e.device()
	slot := slotFor("42 cedar violet moss")
	if err := newDev.JoinPost(ctx, slot, []byte("commit")); err != nil {
		t.Fatal(err)
	}
	// The device showing the code reads first and so takes the second seat.
	if msgs, err := oldDev.JoinRead(ctx, slot, 0, 0); err != nil || len(msgs) != 1 {
		t.Fatalf("old device read: %v %v", msgs, err)
	}
	if _, err := third.JoinRead(ctx, slot, 0, 0); status(err) != http.StatusConflict {
		t.Fatalf("third mailbox read: %v, want 409", err)
	}
	if err := third.JoinPost(ctx, slot, []byte("x")); status(err) != http.StatusConflict {
		t.Fatalf("third mailbox post: %v, want 409", err)
	}
	if err := third.JoinSpend(ctx, slot); status(err) != http.StatusConflict {
		t.Fatalf("third mailbox spend: %v, want 409", err)
	}
	if err := oldDev.JoinPost(ctx, slot, []byte("old keys")); err != nil {
		t.Fatalf("seat holder post: %v", err)
	}
	if err := newDev.JoinSpend(ctx, slot); err != nil {
		t.Fatalf("seat holder spend: %v", err)
	}
}

func TestJoinLookupLimit(t *testing.T) {
	e := newEnv(t, nil)
	guesser, other := e.device(), e.device()
	limit := DefaultLimits().JoinLookupsPerMinute
	for i := range limit {
		if _, err := guesser.JoinRead(ctx, slotFor(strconv.Itoa(i)+" a b c"), 0, 0); err != nil {
			t.Fatalf("lookup %d: %v", i, err)
		}
	}
	if _, err := guesser.JoinRead(ctx, slotFor("over a b c"), 0, 0); status(err) != http.StatusTooManyRequests {
		t.Fatalf("lookup %d of an unknown slot: %v, want 429", limit+1, err)
	}
	if got := e.retryAfter(guesser, "/v1/join/"+slotFor("raw a b c")); got != "60" {
		t.Fatalf("429 Retry-After = %q, want 60", got)
	}
	// A fresh mailbox from the same address is held by the per-IP limit.
	if err := other.JoinPost(ctx, slotFor("21 a b c"), []byte("x")); status(err) != http.StatusTooManyRequests {
		t.Fatalf("lookup from a second mailbox on the same IP: %v, want 429", err)
	}
	// Mailbox requests outside joining are unaffected.
	if _, err := guesser.Inbox(ctx, 0); err != nil {
		t.Fatalf("inbox after the join limit: %v", err)
	}
	e.clock.Advance(time.Minute)
	if _, err := guesser.JoinRead(ctx, slotFor("22 a b c"), 0, 0); err != nil {
		t.Fatalf("lookup a minute later: %v", err)
	}
}

// fromIP sets CF-Connecting-IP on every request, standing in for Cloudflare.
type fromIP struct {
	ip   string
	next http.RoundTripper
}

func (f fromIP) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("CF-Connecting-IP", f.ip)
	return f.next.RoundTrip(r)
}

func (e *env) deviceAt(ip string) *client.Client {
	c := e.device()
	c.HTTP = &http.Client{Transport: fromIP{ip: ip, next: e.srv.Client().Transport}}
	return c
}

func TestFullNonceCacheServesOtherPrefixes(t *testing.T) {
	e := newEnvBehind(t, func(l *Limits) { l.NonceCacheMax = 16 }, true)
	// Two mailboxes on two addresses of one /24 fill the cache.
	flooders := []*client.Client{e.deviceAt("203.0.113.5"), e.deviceAt("203.0.113.77")}
	for i := range 16 {
		if _, err := flooders[i%2].Inbox(ctx, 0); err != nil {
			t.Fatalf("filling request %d: %v", i, err)
		}
	}
	if n := e.relay.nonces.size(); n != 16 {
		t.Fatalf("cache holds %d, want 16", n)
	}
	if _, err := e.deviceAt("203.0.113.200").Inbox(ctx, 0); status(err) != http.StatusTooManyRequests {
		t.Fatalf("a third address in the full prefix: %v, want 429", err)
	}
	// Other networks are still served, IPv4 and IPv6, by mailboxes old and new.
	for _, ip := range []string{"198.51.100.7", "2001:db8:aa::1", "192.0.2.9"} {
		if _, err := e.deviceAt(ip).Inbox(ctx, 0); err != nil {
			t.Fatalf("request from %s with the cache full: %v", ip, err)
		}
	}
	if _, err := flooders[0].Inbox(ctx, 0); status(err) != http.StatusTooManyRequests {
		t.Fatalf("the flooding prefix again: %v, want 429", err)
	}
}

func TestNonceCacheFairShare(t *testing.T) {
	c := newNonceCache(&fakeClock{now: time.Unix(1000, 0)}, 300*time.Second, 4, 100)
	add := func(prefix, nonce string) nonceResult { return c.add("mb", prefix, nonce, 1000, 1000) }
	for i := range 4 {
		if add("a", fmt.Sprint(i)) != nonceFresh {
			t.Fatal("filling the cache")
		}
	}
	// Full, and prefix a holds every entry: it is over its share and refused with 429...
	if r := add("a", "4"); r != noncePrefixOverShare {
		t.Fatalf("prefix over its share: %v, want refused with 429", r)
	}
	// ...while a new prefix's share is 4/2 = 2, it holds none, and it is admitted past max.
	if r := add("b", "5"); r != nonceFresh {
		t.Fatalf("prefix under its share: %v, want admitted", r)
	}
	// The hard ceiling of 1.25×max answers 503 whatever the shares.
	if r := add("c", "6"); r != nonceCacheFull {
		t.Fatalf("past the ceiling: %v, want 503", r)
	}
}

// A scanned join takes about 13 lookups on one home network, and a second device is often added
// right after the first, so four mailboxes behind one address (two hosts' and two guests') make
// two joins' worth of lookups inside one minute without a 429.
func TestJoinLookupsCoverTwoBackToBackJoins(t *testing.T) {
	e := newEnv(t, nil)
	const perJoin = 13
	if limit := DefaultLimits().JoinLookupsPerMinute; limit < 2*perJoin*2 {
		t.Fatalf("JoinLookupsPerMinute = %d, want at least twice two joins' %d lookups", limit, 2*perJoin)
	}
	for join := range 2 {
		host, guest := e.device(), e.device()
		for i := range perJoin {
			slot := slotFor(fmt.Sprintf("%d %d a b", join, i))
			if _, err := host.JoinRead(ctx, slot, 0, 0); err != nil {
				t.Fatalf("join %d host lookup %d: %v", join, i, err)
			}
		}
		for i := range perJoin {
			slot := slotFor(fmt.Sprintf("%d %d c d", join, i))
			if _, err := guest.JoinRead(ctx, slot, 0, 0); err != nil {
				t.Fatalf("join %d guest lookup %d: %v", join, i, err)
			}
		}
	}
}

// retryAfter signs a GET for target as c and returns the Retry-After header of the answer.
func (e *env) retryAfter(c *client.Client, target string) string {
	e.t.Helper()
	req, err := http.NewRequest("GET", e.srv.URL+target, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := c.Sign(req, nil); err != nil {
		e.t.Fatal(err)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.Header.Get("Retry-After")
}

func TestRateLimitedRequestsTakeNoNonceSpace(t *testing.T) {
	e := newEnv(t, func(l *Limits) { l.SendsPerMinute = 1; l.JoinLookupsPerMinute = 1 })
	a, b := e.device(), e.device()
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	if err := a.JoinPost(ctx, slotFor("1 a b c"), []byte("x")); err != nil {
		t.Fatal(err)
	}
	before := e.relay.nonces.size()
	for range 5 {
		if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); status(err) != http.StatusTooManyRequests {
			t.Fatalf("send over the limit: %v", err)
		}
		if _, err := a.JoinRead(ctx, slotFor("2 a b c"), 0, 0); status(err) != http.StatusTooManyRequests {
			t.Fatalf("join over the limit: %v", err)
		}
	}
	if after := e.relay.nonces.size(); after != before {
		t.Fatalf("rate-limited requests took %d nonce entries", after-before)
	}
}

func TestItemIDsArePerMailbox(t *testing.T) {
	e := newEnv(t, nil)
	a, b, c := e.device(), e.device(), e.device()
	// Interleaved sends: some to b only, some to c only, some to both.
	var wantB, wantC []byte
	for i := range 12 {
		var to []string
		switch i % 3 {
		case 0:
			to = []string{b.Mailbox()}
			wantB = append(wantB, byte(i))
		case 1:
			to = []string{c.Mailbox()}
			wantC = append(wantC, byte(i))
		default:
			to = []string{c.Mailbox(), b.Mailbox()}
			wantB = append(wantB, byte(i))
			wantC = append(wantC, byte(i))
		}
		if err := a.Send(ctx, to, blob(1024, byte(i))); err != nil {
			t.Fatal(err)
		}
	}
	for name, d := range map[string]struct {
		c    *client.Client
		want []byte
	}{"b": {b, wantB}, "c": {c, wantC}} {
		items, err := d.c.Inbox(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != len(d.want) {
			t.Fatalf("%s: %d items, want %d", name, len(items), len(d.want))
		}
		for i, it := range items {
			// Strictly increasing in the mailbox's own arrival order, whatever went to the other.
			if !wire.ValidItemID(it.ID) || it.Blob[0] != d.want[i] || (i > 0 && it.ID <= items[i-1].ID) {
				t.Fatalf("%s item %d: id %s blob %d, want blob %d after %v", name, i, it.ID, it.Blob[0], d.want[i], items[:i])
			}
		}
	}
}

func TestInboxAfter(t *testing.T) {
	e := newEnv(t, nil)
	a, b := e.device(), e.device()
	var ids []string
	for i := range 4 {
		if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, byte(i))); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, seqID(i+1))
	}
	items, err := b.InboxAfter(ctx, ids[1], 0)
	if err != nil || len(items) != 2 || items[0].ID != ids[2] || items[1].ID != ids[3] {
		t.Fatalf("after %s: %+v %v", ids[1], items, err)
	}
	// An item from a sender the app cannot open yet stays unacknowledged; reading past it still
	// works, and so does naming an item that was acknowledged and deleted.
	if err := b.Ack(ctx, ids[2]); err != nil {
		t.Fatal(err)
	}
	items, err = b.InboxAfter(ctx, ids[2], 0)
	if err != nil || len(items) != 1 || items[0].ID != ids[3] {
		t.Fatalf("after an acknowledged id: %+v %v", items, err)
	}
	if items, _ := b.InboxAfter(ctx, ids[3], 0); len(items) != 0 {
		t.Fatalf("after the newest id: %d items", len(items))
	}
	if items, _ := b.Inbox(ctx, 0); len(items) != 3 {
		t.Fatalf("without after: %d items, want 3", len(items))
	}

	// The page caps hold with after: 70 more small items, read after ids[3], give 64.
	for range 70 {
		if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 9)); err != nil {
			t.Fatal(err)
		}
	}
	if items, _ := b.InboxAfter(ctx, ids[3], 0); len(items) != 64 {
		t.Fatalf("page after: %d items, want 64", len(items))
	}

	for _, q := range []string{"?after=", "?after=123", "?after=000000000000000x", "?after=00000000000000001", "?after=1&after=2"} {
		if err := b.Do(ctx, "GET", "/v1/inbox"+q, nil, nil); status(err) != http.StatusBadRequest {
			t.Errorf("inbox%s: %v, want 400", q, err)
		}
	}
}

func TestLongPollAfterWakesOnlyForNewerItems(t *testing.T) {
	e := newEnv(t, nil)
	a, b := e.device(), e.device()
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	stuck := seqID(1)
	// The item b cannot process stays; a plain long-poll returns it at once, one with after
	// waits for the next arrival.
	start := time.Now()
	done := make(chan []client.Item, 1)
	go func() {
		items, err := b.InboxAfter(ctx, stuck, 25)
		if err != nil {
			t.Error(err)
		}
		done <- items
	}()
	time.Sleep(300 * time.Millisecond)
	select {
	case items := <-done:
		t.Fatalf("long-poll after the stuck item returned early with %d items", len(items))
	default:
	}
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 2)); err != nil {
		t.Fatal(err)
	}
	next := seqID(2)
	select {
	case items := <-done:
		if len(items) != 1 || items[0].ID != next {
			t.Fatalf("long-poll after returned %+v", items)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("long-poll did not return on arrival")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("long-poll after never returned")
	}
}

func TestSendAnswersEmpty(t *testing.T) {
	e := newEnv(t, nil)
	a, b := e.device(), e.device()
	var out map[string]any
	if err := a.Do(ctx, "POST", "/v1/send", map[string]any{"to": []string{b.Mailbox()}, "blob": wire.Encode(blob(1024, 1))}, &out); err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 {
		t.Fatalf("send answered %v, want {}", out)
	}
}

func TestIDsFollowTimeAcrossMailboxRecreation(t *testing.T) {
	e := newEnv(t, nil)
	a, b := e.device(), e.device()
	for i := range 3 {
		if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, byte(i))); err != nil {
			t.Fatal(err)
		}
	}
	items, _ := b.Inbox(ctx, 0)
	cursor := items[len(items)-1].ID
	if cursor != seqID(3) {
		t.Fatalf("three items in one microsecond end at %s, want %s", cursor, seqID(3))
	}
	// After everything is acknowledged the mailbox's last id is kept, so the next item in the
	// same microsecond still sorts after the cursor.
	_ = b.Ack(ctx, items[0].ID, items[1].ID, items[2].ID)
	_ = a.Send(ctx, []string{b.Mailbox()}, blob(1024, 3))
	if got, _ := b.InboxAfter(ctx, cursor, 0); len(got) != 1 || got[0].ID <= cursor {
		t.Fatalf("after acknowledging everything: %+v", got)
	}

	// Delete and recreate the mailbox: only its last id survives (to the hour once it is behind
	// the clock), and the next id comes from the arrival time, above the old cursor.
	if err := b.DeleteMailbox(ctx); err != nil {
		t.Fatal(err)
	}
	if tot := e.totals(); tot.Items != 0 {
		t.Fatalf("deleted mailbox left %d items", tot.Items)
	}
	e.clock.Advance(time.Second)
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 4)); err != nil {
		t.Fatal(err)
	}
	got, err := b.InboxAfter(ctx, cursor, 0)
	if err != nil || len(got) != 1 || got[0].ID <= cursor || got[0].Blob[0] != 4 {
		t.Fatalf("recreated mailbox read after the old cursor: %+v %v", got, err)
	}
	if want := fmt.Sprintf("%016d", e.clock.Now().UnixMicro()); got[0].ID != want {
		t.Fatalf("id %s, want the arrival time %s", got[0].ID, want)
	}
}
