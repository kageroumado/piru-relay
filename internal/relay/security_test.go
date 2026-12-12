package relay

// Tests of the bounds that keep callers from exhausting the host: disk, memory, long-polls,
// replay after a restart, and each network's share of all three.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/edwards25519"

	"github.com/kageroumado/piru-relay/wire"
)

func randID() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return wire.Encode(b)
}

// Items for ids that never made a request live a day, not 30.
func TestUnknownRecipientsExpireInADay(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	for i := range 20 {
		to := make([]string, 32)
		for j := range to {
			to[j] = randID()
		}
		body, _ := json.Marshal(map[string]any{"to": to, "blob": wire.Encode(blob(1<<20, 1))})
		if resp := e.send(rawRequest{method: "POST", target: "/v1/send", body: body, key: key}); resp.StatusCode != 200 {
			t.Fatalf("send %d: %d", i, resp.StatusCode)
		}
	}
	if tot := e.totals(); tot.Items != 640 || tot.Blobs != 20 {
		t.Fatalf("after the sends: %+v", tot)
	}
	e.clock.Advance(24*time.Hour - time.Second)
	e.relay.Sweep()
	if tot := e.totals(); tot.Items != 640 {
		t.Fatalf("expired early: %+v", tot)
	}
	e.clock.Advance(time.Second)
	if _, err := e.relay.Sweep(); err != nil {
		t.Fatal(err)
	}
	if tot := e.totals(); tot.Items != 0 || tot.Blobs != 0 || tot.ChargedBytes != 0 {
		t.Fatalf("a day later: %+v", tot)
	}
	if tot := e.totals(); tot.Mailboxes != 1 {
		t.Fatalf("sending created recipient mailboxes: %d", tot.Mailboxes)
	}
}

// A recipient that has made a request keeps its items the full 30 days, which is what
// a joining device's welcome relies on (the guest posts to the join slot before the host sends).
func TestJoinedGuestGetsFullLifetime(t *testing.T) {
	e := newEnv(t, nil)
	host, guest := e.device(), e.device()
	if err := guest.JoinPost(ctx, slotFor("7 amber otter fig"), []byte("commit")); err != nil {
		t.Fatal(err)
	}
	if err := host.Send(ctx, []string{guest.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(29 * 24 * time.Hour)
	e.relay.Sweep()
	if items, err := guest.Inbox(ctx, 0); err != nil || len(items) != 1 {
		t.Fatalf("welcome after 29 days: %d items, %v", len(items), err)
	}
}

// The store budget and the free-disk floor refuse a send with 503.
func TestStoreBudgetAndDiskFloor(t *testing.T) {
	e := newEnv(t, func(l *Limits) { l.StoreBudget = 1 << 20 })
	a, b := e.device(), e.device()
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1<<20, 1)); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("send past the store budget: %v, want 503", err)
	}
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatalf("small send under the budget: %v", err)
	}

	var mu sync.Mutex
	free := int64(10 << 30)
	e2 := newEnv(t, nil)
	e2.relay.free = func() (int64, error) {
		mu.Lock()
		defer mu.Unlock()
		return free, nil
	}
	x, y := e2.device(), e2.device()
	if err := x.Send(ctx, []string{y.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatalf("with room on disk: %v", err)
	}
	mu.Lock()
	free = e2.relay.lim.MinFreeBytes + 512
	mu.Unlock()
	if err := x.Send(ctx, []string{y.Mailbox()}, blob(1024, 1)); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("below the free-disk floor: %v, want 503", err)
	}
	e2.relay.free = func() (int64, error) { return 0, errors.New("statfs failed") }
	if err := x.Send(ctx, []string{y.Mailbox()}, blob(1024, 1)); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("with the disk check failing: %v, want 503", err)
	}
}

// One IP's stored bytes per day are capped, and an IPv6 /40 caps the /48s in it.
func TestDailyByteQuotaPerIP(t *testing.T) {
	// Blob bytes alone, so the arithmetic below counts blobs (TestSendChargesEachRecipient
	// covers the per-recipient charge).
	e := newEnvBehind(t, func(l *Limits) { l.IPBytesPerDay = 8 << 10; l.ItemCharge = 0 }, true)
	a := e.deviceAt("203.0.113.7")
	b := e.device()
	for i := range 2 {
		if err := a.Send(ctx, []string{b.Mailbox()}, blob(4<<10, 1)); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1<<10, 1)); status(err) != http.StatusTooManyRequests {
		t.Fatalf("past the day's bytes: %v, want 429", err)
	}
	if err := e.deviceAt("203.0.113.8").Send(ctx, []string{b.Mailbox()}, blob(4<<10, 1)); err != nil {
		t.Fatalf("another address: %v", err)
	}
	e.clock.Advance(24 * time.Hour)
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(4<<10, 1)); err != nil {
		t.Fatalf("the next day: %v", err)
	}

	// Four /48s in one /40 fill it; a fifth /48 there is refused, one outside is not.
	e2 := newEnvBehind(t, func(l *Limits) { l.IPBytesPerDay = 4 << 10; l.ItemCharge = 0 }, true)
	r := e2.device()
	for i := range wideFactor {
		ip := fmt.Sprintf("2001:db8:%x::1", i)
		if err := e2.deviceAt(ip).Send(ctx, []string{r.Mailbox()}, blob(4<<10, 1)); err != nil {
			t.Fatalf("/48 %d: %v", i, err)
		}
	}
	if err := e2.deviceAt("2001:db8:ff::1").Send(ctx, []string{r.Mailbox()}, blob(1<<10, 1)); status(err) != http.StatusTooManyRequests {
		t.Fatalf("fifth /48 in a full /40: %v, want 429", err)
	}
	if err := e2.deviceAt("2001:db9::1").Send(ctx, []string{r.Mailbox()}, blob(1<<10, 1)); err != nil {
		t.Fatalf("a /48 in another /40: %v", err)
	}
}

// One IP creates a bounded number of mailboxes an hour.
func TestNewMailboxesPerIP(t *testing.T) {
	e := newEnvBehind(t, func(l *Limits) { l.NewMailboxesPerHour = 3 }, true)
	for i := range 3 {
		if _, err := e.deviceAt("198.51.100.1").Inbox(ctx, 0); err != nil {
			t.Fatalf("mailbox %d: %v", i, err)
		}
	}
	old := e.deviceAt("198.51.100.1")
	if _, err := old.Inbox(ctx, 0); status(err) != http.StatusTooManyRequests {
		t.Fatalf("fourth new mailbox in an hour: %v, want 429", err)
	}
	if tot := e.totals(); tot.Mailboxes != 3 {
		t.Fatalf("%d mailboxes, want 3", tot.Mailboxes)
	}
	e.clock.Advance(20 * time.Minute)
	if _, err := old.Inbox(ctx, 0); err != nil {
		t.Fatalf("20 minutes later: %v", err)
	}
	// An existing mailbox is never held by the limit.
	for range 5 {
		if _, err := old.Inbox(ctx, 0); err != nil {
			t.Fatalf("existing mailbox: %v", err)
		}
	}
}

// Sends and inbox reads draw from separate pools, so a full one
// never blocks the other; past a pool's slots a request waits, then gets 503.
func TestSendAndInboxPools(t *testing.T) {
	e := newEnv(t, func(l *Limits) {
		l.SendConcurrency = 2
		l.InboxConcurrency = 2
		l.HeavyPerIP = 2
		l.HeavyWait = 100 * time.Millisecond
	})
	a, b := e.device(), e.device()
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	hold := func(pool *slots) func() {
		r1, ok1 := pool.tryAcquire(slotCap{key: "elsewhere-1", cap: 2})
		r2, ok2 := pool.tryAcquire(slotCap{key: "elsewhere-2", cap: 2})
		if !ok1 || !ok2 {
			t.Fatal("could not take the slots")
		}
		return func() { r1(); r2() }
	}

	release := hold(e.relay.sendSlots)
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("send with every send slot held: %v, want 503", err)
	}
	if items, err := b.Inbox(ctx, 0); err != nil || len(items) != 1 {
		t.Fatalf("inbox read with the send pool full: %d items, %v", len(items), err)
	}
	release()

	release = hold(e.relay.inboxSlots)
	if _, err := b.Inbox(ctx, 0); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("inbox with items and every inbox slot held: %v, want 503", err)
	}
	if items, err := a.Inbox(ctx, 0); err != nil || len(items) != 0 {
		t.Fatalf("an empty inbox needs no slot: %v, %v", items, err)
	}
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatalf("send with the inbox pool full: %v", err)
	}
	release()

	s := newSlots(3)
	narrow, wide := slotCap{key: "n:a", cap: 1}, slotCap{key: "w:a", cap: 2}
	rel, ok := s.tryAcquire(narrow, wide)
	if !ok {
		t.Fatal("first slot")
	}
	if _, ok := s.tryAcquire(narrow, wide); ok {
		t.Fatal("one key took two slots past its cap of 1")
	}
	if _, ok := s.tryAcquire(slotCap{key: "n:b", cap: 1}, wide); !ok {
		t.Fatal("a second /48 in the /40")
	}
	if _, ok := s.tryAcquire(slotCap{key: "n:c", cap: 1}, wide); ok {
		t.Fatal("a third /48 took a slot past its /40's cap of 2")
	}
	rel()
	rel()
	if _, ok := s.tryAcquire(narrow, wide); !ok {
		t.Fatal("release did not free the slot (or a double release went negative)")
	}
}

// slowSend starts a send whose body never arrives, with valid-looking headers and a signature
// that would never verify, from ip. It returns once the relay has reserved the upload.
func slowSend(t *testing.T, e *env, ip string, length int64) {
	stalledBody(t, e, "/v1/send", ip, length)
}

// stalledBody starts a request to target whose body never arrives, and returns once its bytes are
// reserved in the upload pool.
func stalledBody(t *testing.T, e *env, target, ip string, length int64) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	req, _ := http.NewRequest("POST", e.srv.URL+target, pr)
	req.ContentLength = length
	req.Header.Set(wire.HeaderKey, wire.Encode(key.Public().(ed25519.PublicKey)))
	req.Header.Set(wire.HeaderTime, strconv.FormatInt(e.clock.Now().Unix(), 10))
	req.Header.Set(wire.HeaderNonce, wire.Encode([]byte("slow-body-nonce1")))
	req.Header.Set(wire.HeaderSignature, wire.Encode(make([]byte, 64)))
	req.Header.Set("CF-Connecting-IP", ip)
	before := e.relay.uploadsHeld()
	go func() {
		resp, err := (&http.Client{}).Do(req)
		if err == nil {
			resp.Body.Close()
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for e.relay.uploadsHeld() == before {
		if time.Now().After(deadline) {
			t.Fatal("the slow upload was never reserved")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// An unauthenticated body that never arrives holds only its upload
// reservation, capped per IP and in bytes, and only until its read deadline.
func TestSlowUploadsAreBounded(t *testing.T) {
	e := newEnvBehind(t, func(l *Limits) {
		l.UploadsPerIP = 1
		l.UploadGrace = 400 * time.Millisecond
		l.UploadMinRate = 1 << 30 // every deadline is the grace alone
		l.UploadBudget = l.SendBodyMax + 8<<10
		l.HeavyWait = 100 * time.Millisecond
	}, true)
	slowSend(t, e, "192.0.2.1", 4096)
	a, b := e.deviceAt("192.0.2.1"), e.deviceAt("192.0.2.2")
	r := e.device()
	if err := a.Send(ctx, []string{r.Mailbox()}, blob(1024, 1)); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("a second upload from the same IP: %v, want 503", err)
	}
	if _, err := a.Inbox(ctx, 0); err != nil {
		t.Fatalf("inbox from the IP holding an upload: %v", err)
	}
	if err := b.Send(ctx, []string{r.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatalf("a send from another IP: %v", err)
	}
	// A body without a length reserves SendBodyMax; with the budget's room taken by the slow
	// upload and that, nothing more fits.
	slowSend(t, e, "192.0.2.3", -1)
	if err := b.Send(ctx, []string{r.Mailbox()}, blob(16<<10, 1)); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("a send past the upload budget: %v, want 503", err)
	}
	// The read deadline ends both slow uploads and frees their bytes.
	deadline := time.Now().Add(5 * time.Second)
	for e.relay.uploadsHeld() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("slow uploads still hold %d bytes past their deadline", e.relay.uploadsHeld())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := a.Send(ctx, []string{r.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatalf("a send once the slow upload ended: %v", err)
	}
}

// The defaults bound memory.
func TestMemoryDefaults(t *testing.T) {
	l := DefaultLimits()
	if l.NonceCacheMax > 1<<18 || l.SendConcurrency+l.InboxConcurrency > 16 || l.UploadBudget > 32<<20 ||
		l.RequestBurst > 120 || l.PollsTotal > 5000 {
		t.Fatalf("limits drifted: %+v", l)
	}
	// One IP gets RequestBurst requests at once, then the per-minute rate.
	e := newEnv(t, nil)
	c := e.device()
	limited := 0
	for range l.RequestBurst + 1 {
		if _, err := c.Inbox(ctx, 0); status(err) == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited != 1 {
		t.Fatalf("%d of %d requests at once refused, want 1", limited, l.RequestBurst+1)
	}
}

// The streamed inbox answer is one valid JSON object with every item.
func TestInboxStreamsValidJSON(t *testing.T) {
	e := newEnv(t, nil)
	a, b := e.device(), e.device()
	want := map[string]bool{}
	for i, n := range []int{1024, 4096, 16384} {
		bl := blob(n, byte(i+1))
		want[string(bl)] = true
		if err := a.Send(ctx, []string{b.Mailbox()}, bl); err != nil {
			t.Fatal(err)
		}
	}
	var raw json.RawMessage
	if err := b.Do(ctx, "GET", "/v1/inbox", nil, &raw); err != nil {
		t.Fatal(err)
	}
	var page struct {
		Items []struct {
			ID, Blob, From string
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&page); err != nil {
		t.Fatalf("inbox JSON: %v", err)
	}
	if len(page.Items) != 3 {
		t.Fatalf("%d items", len(page.Items))
	}
	for _, it := range page.Items {
		bl, err := wire.Decode(it.Blob)
		if err != nil || !want[string(bl)] || it.From != a.Mailbox() || !wire.ValidItemID(it.ID) {
			t.Fatalf("item %+v: %v", it, err)
		}
	}
}

// Strangers (senders a mailbox has never sent to) fill only their
// share of it, counted per network rather than per sender mailbox; the rest is kept for the
// mailboxes it sends to.
func TestStrangerShares(t *testing.T) {
	e := newEnvBehind(t, func(l *Limits) {
		l.MailboxMaxItems = 5
		l.StrangerMaxItems = 3
		l.NetworkMaxItems = 2
	}, true)
	victim := e.deviceAt("192.0.2.50")
	peer := e.deviceAt("198.51.100.7")
	if err := victim.Send(ctx, []string{peer.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	// Three sybil mailboxes on one /24: the network's share of 2 binds, whichever mailbox sends.
	for i := range 2 {
		if err := e.deviceAt(fmt.Sprintf("198.51.100.%d", 10+i)).Send(ctx, []string{victim.Mailbox()}, blob(1024, 1)); err != nil {
			t.Fatalf("sybil %d: %v", i, err)
		}
	}
	if err := e.deviceAt("198.51.100.12").Send(ctx, []string{victim.Mailbox()}, blob(1024, 1)); status(err) != http.StatusInsufficientStorage {
		t.Fatalf("a third sybil on the same network: %v, want 507", err)
	}
	// Another network gets the strangers' remaining 1.
	if err := e.deviceAt("203.0.113.1").Send(ctx, []string{victim.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatalf("a stranger on another network: %v", err)
	}
	full, err := e.deviceAt("203.0.113.2").SendFull(ctx, []string{peer.Mailbox(), victim.Mailbox()}, blob(1024, 1))
	if err != nil || len(full) != 1 || full[0] != victim.Mailbox() {
		t.Fatalf("past the strangers' share: full %v, %v", full, err)
	}
	// The peer, on the sybils' network, still reaches the reserved part.
	for i := range 2 {
		if err := peer.Send(ctx, []string{victim.Mailbox()}, blob(1024, 1)); err != nil {
			t.Fatalf("peer send %d: %v", i, err)
		}
	}
	if err := peer.Send(ctx, []string{victim.Mailbox()}, blob(1024, 1)); status(err) != http.StatusInsufficientStorage {
		t.Fatalf("past the mailbox's own cap: %v, want 507", err)
	}

	// A brand-new guest has no peers: the host's welcome is a stranger's, and fits.
	host, guest := e.deviceAt("192.0.2.60"), e.deviceAt("192.0.2.61")
	if err := guest.JoinPost(ctx, slotFor("9 amber otter fig"), []byte("commit")); err != nil {
		t.Fatal(err)
	}
	if err := host.Send(ctx, []string{guest.Mailbox()}, blob(16<<10, 1)); err != nil {
		t.Fatalf("welcome to a new guest: %v", err)
	}
}

// A request signed before the process started is refused, so a restart (which
// empties the nonce cache) does not reopen the replay of a request the old process accepted.
func TestReplayAfterRestart(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	ts := strconv.FormatInt(e.clock.Now().Unix(), 10)
	nonce := wire.Encode([]byte("0123456789abcdef"))
	do := func(url string) *http.Response {
		msg := wire.SigningString("DELETE", "/v1/mailbox", ts, nonce, nil)
		req, _ := http.NewRequest("DELETE", url+"/v1/mailbox", nil)
		req.Header.Set(wire.HeaderKey, wire.Encode(key.Public().(ed25519.PublicKey)))
		req.Header.Set(wire.HeaderTime, ts)
		req.Header.Set(wire.HeaderNonce, nonce)
		req.Header.Set(wire.HeaderSignature, wire.Encode(ed25519.Sign(key, msg)))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if got := do(e.srv.URL).StatusCode; got != http.StatusNoContent {
		t.Fatalf("original: %d", got)
	}
	if got := do(e.srv.URL).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("replay in the same process: %d, want 401", got)
	}
	e.clock.Advance(200 * time.Second)
	restarted := New(Options{Store: e.store, Clock: e.clock, Limits: DefaultLimits(), Hosts: []string{testHost}, AuthV1: true})
	srv2 := httptest.NewServer(restarted)
	defer srv2.Close()
	resp := do(srv2.URL)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("replay 200 s later after a restart: %d, want 503", resp.StatusCode)
	}
	if ra, _ := strconv.Atoi(resp.Header.Get("Retry-After")); ra != 203 {
		t.Fatalf("Retry-After %q, want 203 (200 s, the 2 s margin, 1)", resp.Header.Get("Retry-After"))
	}
}

// Long-polls are capped per mailbox and in all; past a cap a request reads once.
func TestLongPollCaps(t *testing.T) {
	e := newEnv(t, func(l *Limits) { l.PollsPerMailbox = 1; l.PollsTotal = 2 })
	a, b, c := e.device(), e.device(), e.device()
	started := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for _, d := range []*struct{ inbox func() }{
		{func() { _, _ = a.Inbox(ctx, 3) }},
		{func() { _, _ = b.Inbox(ctx, 3) }},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			started <- struct{}{}
			d.inbox()
		}()
	}
	<-started
	<-started
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.relay.polls.mu.Lock()
		held := e.relay.polls.held
		e.relay.polls.mu.Unlock()
		if held == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d long-polls waiting, want 2", held)
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	if _, err := a.Inbox(ctx, 3); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("a second long-poll for one mailbox: %v, want 503", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("a second long-poll for one mailbox waited past the per-mailbox cap")
	}
	start = time.Now()
	if _, err := c.Inbox(ctx, 3); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("a long-poll past the global cap: %v, want 503", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("a long-poll waited past the global cap")
	}
	// Refused but with something waiting: the items are answered.
	if err := a.Send(ctx, []string{c.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	if items, err := c.Inbox(ctx, 3); err != nil || len(items) != 1 {
		t.Fatalf("refused long-poll with an item waiting: %d items, %v", len(items), err)
	}
	wg.Wait()
}

// An IPv6 network's /48s share twice the per-IP long-poll cap.
func TestLongPollNetworkCap(t *testing.T) {
	e := newEnvBehind(t, func(l *Limits) { l.PollsPerIP = 1 }, true)
	var wg sync.WaitGroup
	for _, ip := range []string{"2001:db8:aa01::1", "2001:db8:aa02::1"} {
		d := e.deviceAt(ip)
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = d.Inbox(ctx, 2) }()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.relay.polls.mu.Lock()
		held := e.relay.polls.held
		e.relay.polls.mu.Unlock()
		if held == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d long-polls waiting, want 2", held)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := e.deviceAt("2001:db8:aa03::1").Inbox(ctx, 2); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("a third /48 of the network: %v, want 503", err)
	}
	if _, err := e.deviceAt("2001:db8:bb01::1").Inbox(ctx, 0); err != nil {
		t.Fatalf("another network: %v", err)
	}
	wg.Wait()
}

// A small-order public key is refused, whatever it signs.
func TestSmallOrderKeysRefused(t *testing.T) {
	e := newEnv(t, nil)
	identity := make([]byte, 32)
	identity[0] = 1
	sig := make([]byte, 64)
	sig[0] = 1 // R = identity, S = 0: verifies for the identity key over any message
	for _, target := range []string{"/v1/inbox", "/v1/inbox?wait=0"} {
		req, _ := http.NewRequest("GET", e.srv.URL+target, nil)
		req.Header.Set(wire.HeaderKey, wire.Encode(identity))
		req.Header.Set(wire.HeaderTime, strconv.FormatInt(e.clock.Now().Unix(), 10))
		req.Header.Set(wire.HeaderNonce, wire.Encode([]byte(target + "................")[:16]))
		req.Header.Set(wire.HeaderSignature, wire.Encode(sig))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("identity key with the forged signature, %s: %d, want 401", target, resp.StatusCode)
		}
	}
	if tot := e.totals(); tot.Mailboxes != 0 {
		t.Fatal("the identity key got a mailbox")
	}

	for _, enc := range smallOrderEncodings(t) {
		if !smallOrder(enc) {
			t.Errorf("small-order encoding %x accepted", enc)
		}
	}
	for range 200 {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		if smallOrder(pub) {
			t.Fatalf("an ordinary key %x was refused", pub)
		}
	}
}

// smallOrderEncodings derives the eight points of order dividing 8 from a random point P (its
// torsion part is P - [8⁻¹ mod L][8]P), then adds every non-canonical encoding of them that
// crypto/ed25519 would still decode: y + p where y + p < 2^255, and the sign bit set where x = 0.
func smallOrderEncodings(t *testing.T) [][]byte {
	t.Helper()
	eightBytes := make([]byte, 32)
	eightBytes[0] = 8
	eight, err := new(edwards25519.Scalar).SetCanonicalBytes(eightBytes)
	if err != nil {
		t.Fatal(err)
	}
	inv := new(edwards25519.Scalar).Invert(eight)
	identity := edwards25519.NewIdentityPoint()
	var torsion *edwards25519.Point
	for torsion == nil {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		p, err := new(edwards25519.Point).SetBytes(b)
		if err != nil {
			continue
		}
		prime := new(edwards25519.Point).ScalarMult(inv, new(edwards25519.Point).MultByCofactor(p))
		tp := new(edwards25519.Point).Subtract(p, prime)
		four := new(edwards25519.Point).Add(tp, tp)
		four.Add(four, four)
		if four.Equal(identity) == 0 { // order exactly 8: it generates all eight
			torsion = tp
		}
	}
	var out [][]byte
	q := edwards25519.NewIdentityPoint()
	for range 8 {
		out = append(out, q.Bytes())
		q = new(edwards25519.Point).Add(q, torsion)
	}
	pBytes := append([]byte{0xed}, bytes.Repeat([]byte{0xff}, 30)...)
	pBytes = append(pBytes, 0x7f)
	seen := map[string]bool{}
	for _, c := range out {
		seen[string(c)] = true
	}
	add := func(b []byte) {
		if !seen[string(b)] {
			seen[string(b)] = true
			out = append(out, b)
		}
	}
	for _, c := range out[:8] {
		yHigh := bytes.Equal(c[1:31], make([]byte, 30)) && c[31]&0x7f == 0
		if yHigh && c[0] < 19 { // y + p still fits in 255 bits
			np := append([]byte(nil), pBytes...)
			np[0] += c[0]
			add(np)
			add(withSign(np))
		}
		pMinusOne := c[0] == 0xec && bytes.Equal(c[1:31], pBytes[1:31]) && c[31] == 0x7f
		if yHigh && c[0] == 1 || pMinusOne { // x = 0: y = 1 or y = p - 1
			add(withSign(c))
		}
	}
	if len(out) != 14 {
		t.Fatalf("%d small-order encodings derived, want 14", len(out))
	}
	return out
}

func withSign(b []byte) []byte {
	c := append([]byte(nil), b...)
	c[31] |= 0x80
	return c
}

// A request signed more than 2 s ahead of the relay's clock is refused with 401
// "clock" and the relay's time, so the start rule covers everything a previous process accepted.
func TestFutureSignedRefused(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	now := e.clock.Now().Unix()
	for _, c := range []struct {
		ahead int64
		want  int
	}{{2, http.StatusNoContent}, {3, http.StatusUnauthorized}, {250, http.StatusUnauthorized}, {-301, http.StatusUnauthorized}} {
		resp := e.send(rawRequest{method: "DELETE", target: "/v1/push", key: key, ts: strconv.FormatInt(now+c.ahead, 10)})
		if resp.StatusCode != c.want {
			t.Fatalf("signed %+d s: %d, want %d", c.ahead, resp.StatusCode, c.want)
		}
		if c.want == http.StatusUnauthorized {
			if got := resp.Header.Get(wire.HeaderServerTime); got != strconv.FormatInt(now, 10) {
				t.Fatalf("signed %+d s: Piru-Server-Time %q", c.ahead, got)
			}
		}
	}
	// The latest accepted time, now + 2, falls under the next process's start rule.
	resp := e.send(rawRequest{method: "DELETE", target: "/v1/push", key: key, ts: strconv.FormatInt(now+2, 10)})
	resp.Body.Close()
	restarted := New(Options{Store: e.store, Clock: e.clock, Limits: DefaultLimits(), Hosts: []string{testHost}, AuthV1: true})
	srv2 := httptest.NewServer(restarted)
	defer srv2.Close()
	e2 := &env{t: t, srv: srv2, relay: restarted, store: e.store, clock: e.clock}
	if got := e2.send(rawRequest{method: "DELETE", target: "/v1/push", key: key, ts: strconv.FormatInt(now+2, 10)}).StatusCode; got != http.StatusServiceUnavailable {
		t.Fatalf("replay of a +2 s request after a restart: %d, want 503", got)
	}
}

// An IPv4 /24 is one network. Its addresses share four daily byte
// quotas between them, and their kept nonces share one network's part of the table, as an
// IPv6 /40's /48s do.
func TestIPv4NetworkKeys(t *testing.T) {
	e := newEnvBehind(t, func(l *Limits) { l.IPBytesPerDay = 2048; l.ItemCharge = 0 }, true)
	r := e.device()
	stored := 0
	for i := range 8 {
		d := e.deviceAt(fmt.Sprintf("198.51.100.%d", i+1))
		for range 2 {
			if err := d.Send(ctx, []string{r.Mailbox()}, blob(1024, 1)); err == nil {
				stored++
			} else if status(err) != http.StatusTooManyRequests {
				t.Fatalf("send: %v", err)
			}
		}
	}
	if stored != 8 {
		t.Fatalf("one /24 stored %d KiB in a day, want 4 quotas of 2 KiB", stored)
	}
	if err := e.deviceAt("203.0.113.1").Send(ctx, []string{r.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatalf("another network: %v", err)
	}
	s := &Server{ipHeader: "CF-Connecting-IP"}
	req := httptest.NewRequest("GET", "/v1/health", nil)
	req.Header.Set("CF-Connecting-IP", "2001:db8:aa01::1")
	a := s.clientKeys(req).wide
	req.Header.Set("CF-Connecting-IP", "2001:db8:aa02::1")
	if b := s.clientKeys(req).wide; a != b {
		t.Fatalf("two /48s of one /40 are charged to %s and %s", a, b)
	}
}

// Storage past half the budget is shared by network. A network that filled
// the store is refused, while a network holding nothing still gets in.
func TestStoreBudgetSharedByNetwork(t *testing.T) {
	e := newEnvBehind(t, nil, true)
	used, err := e.store.Used()
	if err != nil {
		t.Fatal(err)
	}
	e.relay.lim.StoreBudget = used + 4<<20
	r := e.device()
	flooder := e.deviceAt("203.0.113.7")
	sent := 0
	for ; sent < 100; sent++ {
		err := flooder.Send(ctx, []string{r.Mailbox()}, blob(64<<10, byte(sent)))
		if status(err) == http.StatusServiceUnavailable {
			break
		}
		if err != nil {
			t.Fatalf("send %d: %v", sent, err)
		}
	}
	// Its share with one network present is budget / 2, so it stops near 2 MiB of blobs.
	if sent < 24 || sent > 34 {
		t.Fatalf("one network stored %d × 64 KiB before refusal, want about 32", sent)
	}
	if err := e.deviceAt("198.51.100.9").Send(ctx, []string{r.Mailbox()}, blob(64<<10, 1)); err != nil {
		t.Fatalf("another network after the first filled its share: %v", err)
	}
	if err := flooder.Send(ctx, []string{r.Mailbox()}, blob(64<<10, 1)); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("the filling network again: %v, want 503", err)
	}
}

// Every request body, not only a send's, is reserved in the upload pool and
// read under a deadline for its length.
func TestEveryBodyIsBounded(t *testing.T) {
	e := newEnvBehind(t, func(l *Limits) {
		l.UploadsPerIP = 1
		l.UploadGrace = 300 * time.Millisecond
		l.UploadMinRate = 1 << 30
		l.HeavyWait = 100 * time.Millisecond
	}, true)
	stalledBody(t, e, "/v1/ack", "192.0.2.1", 4096)
	a := e.deviceAt("192.0.2.1")
	if err := a.Ack(ctx, "0000000000000001"); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("a second body from the same IP: %v, want 503", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for e.relay.uploadsHeld() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("a slow ack body outlived its read deadline")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := a.Ack(ctx, "0000000000000001"); err != nil {
		t.Fatalf("an ack once the slow body ended: %v", err)
	}
}

// The upload pool serves waiters in arrival order, a waiter blocked only by
// its own caps does not hold up the rest, and a network's bytes are capped.
func TestSlotsQueue(t *testing.T) {
	s := newSlots(10)
	hold, ok := s.tryAcquireN(8)
	if !ok {
		t.Fatal("first holder")
	}
	// The first waiter needs 5, the second 2: the second would fit now but waits its turn.
	first, second := make(chan func(), 1), make(chan func(), 1)
	go func() {
		rel, _ := s.acquire(ctx, 2*time.Second, 5)
		first <- rel
	}()
	waitQueued(t, s, 1)
	go func() {
		rel, _ := s.acquire(ctx, 2*time.Second, 2)
		second <- rel
	}()
	waitQueued(t, s, 2)
	hold()
	if rel := <-first; rel == nil {
		t.Fatal("first waiter not served")
	} else {
		defer rel()
	}
	if rel := <-second; rel == nil {
		t.Fatal("second waiter not served")
	} else {
		defer rel()
	}
	// Queue order holds even when a later waiter is smaller.
	s2 := newSlots(10)
	hold2, _ := s2.tryAcquireN(8)
	big := make(chan func(), 1)
	go func() {
		rel, _ := s2.acquire(ctx, 2*time.Second, 5)
		big <- rel
	}()
	waitQueued(t, s2, 1)
	if _, ok := s2.acquire(ctx, 50*time.Millisecond, 2); ok {
		t.Fatal("a later, smaller waiter jumped the queue")
	}
	hold2()
	if rel := <-big; rel == nil {
		t.Fatal("the queued waiter was not served")
	}

	n := newSlots(100)
	net := slotCap{key: "w:a", cap: 3, weighted: true}
	r1, ok := n.tryAcquire(net)
	if !ok {
		t.Fatal("one unit for the network")
	}
	blocked := make(chan bool, 1)
	go func() {
		_, ok := n.acquire(ctx, 300*time.Millisecond, 3, net)
		blocked <- ok
	}()
	waitQueued(t, n, 1)
	if _, ok := n.acquire(ctx, 100*time.Millisecond, 50, slotCap{key: "w:b", cap: 100, weighted: true}); !ok {
		t.Fatal("another network waited behind one blocked by its own cap")
	}
	if <-blocked {
		t.Fatal("a network took more than its bytes")
	}
	r1()
}

func (s *slots) tryAcquireN(weight int64) (func(), bool) {
	return s.acquire(ctx, 0, weight)
}

func waitQueued(t *testing.T, s *slots, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		q := len(s.queue)
		s.mu.Unlock()
		if q == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d waiting, want %d", q, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A body is read into one buffer of its declared length.
func TestBodyReadOnce(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 1000)
	r := httptest.NewRequest("POST", "/v1/ack", bytes.NewReader(body))
	got, err := readBody(httptest.NewRecorder(), r, 64<<10)
	if err != nil || len(got) != len(body) || cap(got) != len(body)+1 {
		t.Fatalf("read %d bytes into a buffer of %d, %v", len(got), cap(got), err)
	}
	r.ContentLength = -1
	r.Body = io.NopCloser(bytes.NewReader(make([]byte, 100)))
	if _, err := readBody(httptest.NewRecorder(), r, 64); err == nil {
		t.Fatal("a body past the cap without a length was accepted")
	}
}

// A large waiter at the head blocked by its own network's cap does not
// stall another network's upload, and one key may queue only a few waiters.
func TestSlotsHeadBlockedByOwnCap(t *testing.T) {
	s := newSlots(10)
	capA := slotCap{key: "w:a", cap: 4, weighted: true}
	holdA, ok := s.tryAcquire(capA)
	if !ok {
		t.Fatal("network a's first unit")
	}
	other, _ := s.tryAcquireN(6)
	// Network a's waiter needs 8: over its own cap and over what the pool has left.
	go func() { _, _ = s.acquire(ctx, time.Second, 8, capA) }()
	waitQueued(t, s, 1)
	if _, ok := s.acquire(ctx, 200*time.Millisecond, 2, slotCap{key: "w:b", cap: 10, weighted: true}); !ok {
		t.Fatal("network b waited behind network a's capped waiter")
	}
	other()
	holdA()

	q := newSlots(1)
	full, _ := q.tryAcquireN(1)
	key := slotCap{key: "n:x", cap: 100}
	for range maxQueuedPerKey {
		go func() { _, _ = q.acquire(ctx, time.Second, 1, key) }()
	}
	waitQueued(t, q, maxQueuedPerKey)
	start := time.Now()
	if _, ok := q.acquire(ctx, time.Second, 1, key); ok || time.Since(start) > 100*time.Millisecond {
		t.Fatal("a key past its queued waiters was not refused at once")
	}
	full()
}

// The time to answer a send starts once its storage work is done, so a slow
// check or store does not leave a stored item with an answer that can no longer be written.
func TestSendAnswerDeadlineAfterStore(t *testing.T) {
	e := newEnv(t, func(l *Limits) { l.HeavyIO = 100 * time.Millisecond })
	e.relay.free = func() (int64, error) {
		time.Sleep(300 * time.Millisecond)
		return 1 << 40, nil
	}
	a, b := e.device(), e.device()
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatalf("send after a slow storage check: %v", err)
	}
}

// Refusals are counted per reason, with no identifiers.
func TestRefusalCounters(t *testing.T) {
	var buf bytes.Buffer
	e := newEnv(t, func(l *Limits) { l.SendsPerMinute = 1 })
	e.relay.log = slog.New(slog.NewTextHandler(&buf, nil))
	a, b := e.device(), e.device()
	_ = a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1))
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); status(err) != http.StatusTooManyRequests {
		t.Fatalf("second send: %v", err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.send(rawRequest{method: "DELETE", target: "/v1/push", key: key, ts: strconv.FormatInt(e.clock.Now().Unix()+60, 10)})
	e.relay.LogStats()
	line := buf.String()
	for _, want := range []string{"refused_rate=1", "refused_clock=1", "refused_store_budget=0"} {
		if !strings.Contains(line, want) {
			t.Fatalf("stats line lacks %s: %s", want, line)
		}
	}
	if strings.Contains(line, a.Mailbox()) || strings.Contains(line, "127.0.0.1") {
		t.Fatalf("stats line names a caller: %s", line)
	}
}

// The upload slot covers a body's arrival. A signed send that waits for a send slot, and the
// store write and response after it, hold none of the upload pool.
func TestUploadSlotHeldUntilSendSlot(t *testing.T) {
	e := newEnv(t, func(l *Limits) {
		l.SendConcurrency = 1
		l.HeavyWait = 3 * time.Second
	})
	held, ok := e.relay.sendSlots.acquire(ctx, time.Second, 1)
	if !ok {
		t.Fatal("could not take the only send slot")
	}
	a, b := e.device(), e.device()
	done := make(chan error, 1)
	nonces := e.relay.nonces.size()
	go func() { done <- a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)) }()
	// The nonce is recorded after the signature verifies, so the request has read its body and
	// is now waiting on the send slot.
	deadline := time.Now().Add(2 * time.Second)
	for e.relay.nonces.size() == nonces {
		if time.Now().After(deadline) {
			t.Fatal("the send never reached its handler")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case err := <-done:
		t.Fatalf("send finished while its slot was taken: %v", err)
	default:
	}
	if h := e.relay.uploadsHeld(); h == 0 {
		t.Fatal("a send waiting for its send slot holds no upload bytes for its body")
	}
	held()
	if err := <-done; err != nil {
		t.Fatalf("send after the slot freed: %v", err)
	}
	if h := e.relay.uploadsHeld(); h != 0 {
		t.Fatalf("a finished send still holds %d upload bytes", h)
	}
}

// A send to many ids stores an item's rows for each (about 620 bytes beyond
// the blob), so it is charged ItemCharge per recipient against the IP's daily bytes and its
// network's share; recipients that had no room are given back.
func TestSendChargesEachRecipient(t *testing.T) {
	e := newEnvBehind(t, func(l *Limits) { l.IPBytesPerDay = 40 << 10 }, true)
	a := e.deviceAt("203.0.113.7")
	to := make([]string, 32)
	for i := range to {
		to[i] = randID()
	}
	// 1 KiB + 32 × 1 KiB = 33 KiB of the 40 KiB day.
	if err := a.Send(ctx, to, blob(1024, 1)); err != nil {
		t.Fatalf("first send to 32: %v", err)
	}
	if err := a.Send(ctx, to[:8], blob(1024, 2)); status(err) != http.StatusTooManyRequests {
		t.Fatalf("a second 9 KiB charge past 40 KiB: %v, want 429", err)
	}
	if err := a.Send(ctx, to[:4], blob(1024, 3)); err != nil {
		t.Fatalf("a 5 KiB charge within the day: %v", err)
	}

	// What the store charges the network is the blob plus a charge per stored item, and it
	// all goes when the items do.
	used := e.totals().ChargedBytes
	if want := int64(1024+32*1024) + int64(1024+4*1024); used != want {
		t.Fatalf("network charged %d bytes, want %d", used, want)
	}

	// Recipients with no room give their charge back: all of it on a 507, theirs on a partial
	// send. Each step below fits the 6 KiB day only if the step before it was refunded.
	e2 := newEnvBehind(t, func(l *Limits) {
		l.IPBytesPerDay = 6 << 10
		l.MailboxMaxItems = 1
	}, true)
	x := e2.deviceAt("198.51.100.1")
	full := randID()
	if err := x.Send(ctx, []string{full}, blob(1024, 1)); err != nil { // 2 KiB
		t.Fatalf("filling one mailbox: %v", err)
	}
	if err := x.Send(ctx, []string{full}, blob(1024, 2)); status(err) != http.StatusInsufficientStorage {
		t.Fatalf("send to a full mailbox: %v, want 507", err)
	}
	got, err := x.SendFull(ctx, []string{full, randID()}, blob(1024, 3)) // 3 KiB, 1 KiB back
	if err != nil || len(got) != 1 || got[0] != full {
		t.Fatalf("partial send: full %v, %v", got, err)
	}
	if err := x.Send(ctx, []string{randID()}, blob(1024, 4)); err != nil { // 2 KiB: 6 of 6
		t.Fatalf("after the refunds: %v", err)
	}
	if err := x.Send(ctx, []string{randID()}, blob(1024, 5)); status(err) != http.StatusTooManyRequests {
		t.Fatalf("past the day: %v, want 429", err)
	}
}

// Join messages are stored too (up to 8 × 16 KiB a slot for 10 minutes, a new
// slot per request), so a post is held to the store budget, the disk floor and the IP's day like
// a send.
func TestJoinPostsAreChargedLikeSends(t *testing.T) {
	e := newEnvBehind(t, func(l *Limits) {
		l.IPBytesPerDay = 40 << 10
		l.JoinLookupsPerMinute = 1000
	}, true)
	a := e.deviceAt("203.0.113.7")
	msg := blob(15<<10, 1)
	// 16 KiB charged per post: two fit in 40 KiB, the third does not.
	for i := range 2 {
		if err := a.JoinPost(ctx, randID(), msg); err != nil {
			t.Fatalf("post %d: %v", i, err)
		}
	}
	if err := a.JoinPost(ctx, randID(), msg); status(err) != http.StatusTooManyRequests {
		t.Fatalf("past the day's bytes: %v, want 429", err)
	}
	// A refused post costs nothing.
	e2 := newEnvBehind(t, func(l *Limits) {
		l.IPBytesPerDay = 40 << 10
		l.JoinLookupsPerMinute = 1000
	}, true)
	x, y, z := e2.deviceAt("203.0.113.7"), e2.deviceAt("203.0.113.8"), e2.deviceAt("203.0.113.9")
	slot := randID()
	_ = y.JoinPost(ctx, slot, []byte("a"))
	_ = z.JoinPost(ctx, slot, []byte("b"))
	for i := range 4 {
		if err := x.JoinPost(ctx, slot, msg); status(err) != http.StatusConflict {
			t.Fatalf("third sender, try %d: %v, want 409", i, err)
		}
	}
	if err := x.JoinPost(ctx, randID(), msg); err != nil {
		t.Fatalf("after refused posts: %v", err)
	}

	// The store budget and the disk floor.
	e3 := newEnv(t, nil)
	e3.relay.lim.StoreBudget = 0
	if err := e3.device().JoinPost(ctx, randID(), []byte("m")); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("past the store budget: %v, want 503", err)
	}
	e4 := newEnv(t, nil)
	e4.relay.free = func() (int64, error) { return e4.relay.lim.MinFreeBytes, nil }
	if err := e4.device().JoinPost(ctx, randID(), []byte("m")); status(err) != http.StatusServiceUnavailable {
		t.Fatalf("at the free-disk floor: %v, want 503", err)
	}
}

// The relay remembers who sent to whom (peers) only for PeerTTL after the last
// send: within it a peer's items skip the strangers' share, past it they count against it again.
func TestPeersAreForgottenAfterPeerTTL(t *testing.T) {
	e := newEnv(t, func(l *Limits) {
		l.StrangerMaxItems = 1
		l.NetworkMaxItems = 1
	})
	a, b := e.device(), e.device()
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	twice := func(when string) error {
		t.Helper()
		if err := b.Send(ctx, []string{a.Mailbox()}, blob(1024, 2)); err != nil {
			t.Fatalf("%s, first: %v", when, err)
		}
		err := b.Send(ctx, []string{a.Mailbox()}, blob(1024, 3))
		items, _ := a.Inbox(ctx, 0)
		for _, it := range items {
			_ = a.Ack(ctx, it.ID)
		}
		return err
	}
	e.clock.Advance(e.relay.lim.PeerTTL - 2*time.Hour)
	if _, err := e.relay.Sweep(); err != nil {
		t.Fatal(err)
	}
	if err := twice("within PeerTTL"); err != nil {
		t.Fatalf("a peer's second item within PeerTTL: %v", err)
	}
	e.clock.Advance(3 * time.Hour)
	if _, err := e.relay.Sweep(); err != nil {
		t.Fatal(err)
	}
	if err := twice("past PeerTTL"); status(err) != http.StatusInsufficientStorage {
		t.Fatalf("a forgotten peer's second item: %v, want 507 (a stranger's share of 1)", err)
	}
}

// Bodies are decoded strictly: one JSON object, no unknown fields, nothing
// after it.
func TestBodiesAreStrict(t *testing.T) {
	e := newEnv(t, nil)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	for name, body := range map[string]string{
		"unknown field": `{"ids":["0000000000000001"],"x":1}`,
		"trailing data": `{"ids":["0000000000000001"]}{}`,
		"not an object": `["0000000000000001"]`,
		"short id":      `{"ids":["1"]}`,
		"no ids":        `{"ids":[]}`,
	} {
		if got := e.send(rawRequest{method: "POST", target: "/v1/ack", body: []byte(body), key: key}).StatusCode; got != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, got)
		}
	}
}

// A send tells the pusher which recipients it came to as a stranger, so their
// devices are woken less often; a recipient that has sent to the sender is woken as before.
func TestStrangerSendsAreMarkedForPush(t *testing.T) {
	e := newEnv(t, nil)
	a, b, c := e.device(), e.device(), e.device()
	if err := a.Send(ctx, []string{b.Mailbox()}, blob(1024, 1)); err != nil {
		t.Fatal(err)
	}
	if got := e.pusher.strangerList(); len(got) != 1 || got[0] != b.Mailbox() {
		t.Fatalf("first send to b: strangers %v, want [b]", got)
	}
	// a has sent to b, so b's item for a is a peer's; c is a stranger to a.
	if err := b.Send(ctx, []string{a.Mailbox()}, blob(1024, 2)); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(ctx, []string{a.Mailbox()}, blob(1024, 3)); err != nil {
		t.Fatal(err)
	}
	strangers := e.pusher.strangerList()
	if len(strangers) != 2 || strangers[1] != a.Mailbox() {
		t.Fatalf("strangers %v, want [b a] (only c's item for a)", strangers)
	}
	if all := e.pusher.list(); len(all) != 3 {
		t.Fatalf("woken %v, want three wakes", all)
	}
}
