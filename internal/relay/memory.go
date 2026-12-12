package relay

import (
	"container/heap"
	"context"
	"sync"
	"time"
)

// Clock is the relay's source of time; tests replace it to drive expiry.
type Clock interface {
	Now() time.Time
}

// SystemClock reads the wall clock.
type SystemClock struct{}

// Now returns time.Now().
func (SystemClock) Now() time.Time { return time.Now() }

// limiter is a token bucket per key, held in memory only: a burst of burst tokens, refilled at
// rate tokens per minute.
type limiter struct {
	clock Clock
	burst float64
	rate  float64 // tokens per minute

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// newLimiter returns a limiter of perMinute a minute with a burst of the same size.
func newLimiter(clock Clock, perMinute int) *limiter {
	return newBurstLimiter(clock, perMinute, float64(perMinute))
}

// newBurstLimiter returns a limiter refilled at perMinute a minute with a burst of burst.
func newBurstLimiter(clock Clock, burst int, perMinute float64) *limiter {
	return &limiter{clock: clock, burst: float64(burst), rate: perMinute, buckets: map[string]*bucket{}}
}

// allow spends one token for key, reporting false when none is left.
func (l *limiter) allow(key string) bool {
	now := l.clock.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = min(l.burst, b.tokens+elapsed.Minutes()*l.rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweep drops buckets that have refilled completely, which behave exactly like absent ones.
func (l *limiter) sweep() {
	now := l.clock.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Minutes()*l.rate >= l.burst {
			delete(l.buckets, k)
		}
	}
}

func (l *limiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// ipKeys are the rate-limit keys of one caller: narrow is the IPv4 address or the IPv6 /48,
// wide its network, the IPv4 /24 or the IPv6 /40. A provider that hands each customer an
// address or a /48 cannot multiply a narrow budget past what the network allows.
type ipKeys struct{ narrow, wide string }

// ipLimiter applies one budget to the narrow key and wideFactor times it to the wide key.
type ipLimiter struct{ narrow, wide *limiter }

// wideFactor is how many narrow budgets one network gets.
const wideFactor = 4

func newIPLimiter(clock Clock, burst int, perMinute float64) ipLimiter {
	return ipLimiter{
		narrow: newBurstLimiter(clock, burst, perMinute),
		wide:   newBurstLimiter(clock, burst*wideFactor, perMinute*wideFactor),
	}
}

func (l ipLimiter) allow(k ipKeys) bool {
	if !l.narrow.allow(k.narrow) {
		return false
	}
	return l.wide.allow(k.wide)
}

func (l ipLimiter) sweep() {
	l.narrow.sweep()
	l.wide.sweep()
}

func (l ipLimiter) size() int { return l.narrow.size() + l.wide.size() }

// dailyBytes is a per-caller budget of stored bytes per UTC day, in memory only (a restart
// starts the day's count again). The wide key gets wideFactor times the narrow budget.
type dailyBytes struct {
	clock Clock
	limit int64

	mu   sync.Mutex
	day  int64
	used map[string]int64
}

func newDailyBytes(clock Clock, limit int64) *dailyBytes {
	return &dailyBytes{clock: clock, limit: limit, used: map[string]int64{}}
}

// take charges n bytes to k if both its keys have room, reporting whether it did.
func (d *dailyBytes) take(k ipKeys, n int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if day := d.clock.Now().UTC().Unix() / 86400; day != d.day {
		d.day = day
		clear(d.used)
	}
	if d.used[k.narrow]+n > d.limit {
		return false
	}
	if d.used[k.wide]+n > d.limit*wideFactor {
		return false
	}
	d.used[k.narrow] += n
	d.used[k.wide] += n
	return true
}

// give returns n bytes charged by take for a send that stored nothing.
func (d *dailyBytes) give(k ipKeys, n int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.used[k.narrow] = max(0, d.used[k.narrow]-n)
	d.used[k.wide] = max(0, d.used[k.wide]-n)
}

// slots bounds a scarce resource: total units held at once in all (a holder takes a weight of
// them: 1 for a slot, a body's length for upload bytes), and per key what each slotCap allows (a
// caller names several keys, say its mailbox and its networks). Waiters are served in arrival
// order, except that one blocked by its own keys' caps lets those behind it pass.
type slots struct {
	total int64

	mu    sync.Mutex
	held  int64
	keys  map[string]int64
	queue []*slotWaiter
}

// slotCap is one key a caller is counted under and the most that key may hold: holders, or
// with weighted, units.
type slotCap struct {
	key      string
	cap      int64
	weighted bool
}

type slotWaiter struct {
	weight int64
	keys   []slotCap
	ready  chan func()
}

func newSlots(total int64) *slots {
	return &slots{total: total, keys: map[string]int64{}}
}

// tryAcquire takes one unit if it is free and every key is under its cap, returning its release.
func (s *slots) tryAcquire(keys ...slotCap) (func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) > 0 || !s.fitsLocked(1, keys) {
		return nil, false
	}
	return s.grantLocked(1, keys), true
}

// acquire waits up to wait for weight units, or until ctx ends.
func (s *slots) acquire(ctx context.Context, wait time.Duration, weight int64, keys ...slotCap) (func(), bool) {
	w := &slotWaiter{weight: weight, keys: keys, ready: make(chan func(), 1)}
	s.mu.Lock()
	if s.queuedLocked(keys) >= maxQueuedPerKey {
		s.mu.Unlock()
		return nil, false
	}
	s.queue = append(s.queue, w)
	s.dispatchLocked()
	s.mu.Unlock()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case release := <-w.ready:
		return release, true
	case <-t.C:
	case <-ctx.Done():
	}
	s.mu.Lock()
	for i, q := range s.queue {
		if q == w {
			s.queue = append(s.queue[:i], s.queue[i+1:]...)
			// Waiters behind this one may fit now that it has left.
			s.dispatchLocked()
			s.mu.Unlock()
			return nil, false
		}
	}
	s.mu.Unlock()
	// Granted as the wait ended.
	return <-w.ready, true
}

// capsAllowLocked reports whether every key of a holder of weight is under its cap.
// maxQueuedPerKey is how many waiters one key (an IP, a network) may have queued at once; past
// it acquire fails at once.
const maxQueuedPerKey = 4

// queuedLocked is the most waiters any of keys already has queued.
func (s *slots) queuedLocked(keys []slotCap) int {
	most := 0
	for _, k := range keys {
		n := 0
		for _, q := range s.queue {
			for _, qk := range q.keys {
				if qk.key == k.key {
					n++
				}
			}
		}
		most = max(most, n)
	}
	return most
}

func (s *slots) capsAllowLocked(weight int64, keys []slotCap) bool {
	for _, k := range keys {
		if k.weighted && s.keys[k.key]+weight > k.cap || !k.weighted && s.keys[k.key] >= k.cap {
			return false
		}
	}
	return true
}

func (s *slots) fitsLocked(weight int64, keys []slotCap) bool {
	return s.held+weight <= s.total && s.capsAllowLocked(weight, keys)
}

// dispatchLocked grants waiters in order. One blocked by its own caps is passed over; one
// blocked only by the pool's total stops the rest, so a large body is not starved by smaller
// ones arriving after it.
func (s *slots) dispatchLocked() {
	for i := 0; i < len(s.queue); {
		w := s.queue[i]
		if !s.capsAllowLocked(w.weight, w.keys) {
			i++
			continue
		}
		if s.held+w.weight > s.total {
			return
		}
		s.queue = append(s.queue[:i], s.queue[i+1:]...)
		w.ready <- s.grantLocked(w.weight, w.keys)
	}
}

func (s *slots) grantLocked(weight int64, keys []slotCap) func() {
	s.held += weight
	for _, k := range keys {
		s.keys[k.key] += k.charge(weight)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.held -= weight
			for _, k := range keys {
				if s.keys[k.key] -= k.charge(weight); s.keys[k.key] <= 0 {
					delete(s.keys, k.key)
				}
			}
			s.dispatchLocked()
		})
	}
}

func (k slotCap) charge(weight int64) int64 {
	if k.weighted {
		return weight
	}
	return 1
}

// nonceCache remembers the nonces of authenticated requests, in memory only. A nonce is kept
// per mailbox until its signed time plus the clock-skew window plus one second: past that the
// time check alone refuses a replay, and until then (the last second included) the cache does.
//
// Each mailbox may hold perMailbox nonces at once. A live entry is never evicted: dropping one
// would reopen its replay. Instead, once the cache holds max entries, each nonce is charged to
// its caller's network prefix and only prefixes holding more than their fair share
// (max / prefixes present) are refused, so one network filling the cache does not lock out
// the rest. Those under their share are still admitted, up to a hard ceiling of 1.25×max.
type nonceCache struct {
	clock      Clock
	skew       int64
	max        int
	perMailbox int

	mu       sync.Mutex
	entries  map[nonceKey]*nonceEntry
	order    nonceHeap
	counts   map[string]int // per mailbox
	prefixes map[string]int // per caller network prefix
}

type nonceKey struct{ mailbox, nonce string }

type nonceEntry struct {
	key     nonceKey
	prefix  string
	expires int64 // unix seconds; the nonce is a replay through this second
	index   int
}

// nonceHeap orders entries by expiry, soonest first.
type nonceHeap []*nonceEntry

func (h nonceHeap) Len() int           { return len(h) }
func (h nonceHeap) Less(i, j int) bool { return h[i].expires < h[j].expires }
func (h nonceHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *nonceHeap) Push(x any) {
	e := x.(*nonceEntry)
	e.index = len(*h)
	*h = append(*h, e)
}
func (h *nonceHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	return e
}

func newNonceCache(clock Clock, skew time.Duration, max, perMailbox int) *nonceCache {
	return &nonceCache{
		clock: clock, skew: int64(skew / time.Second), max: max, perMailbox: perMailbox,
		entries: map[nonceKey]*nonceEntry{}, counts: map[string]int{}, prefixes: map[string]int{},
	}
}

type nonceResult int

const (
	nonceFresh nonceResult = iota
	nonceReplayed
	nonceMailboxFull
	noncePrefixOverShare
	nonceCacheFull
)

// add records nonce for mailbox, from a caller in prefix, signed at signedAt, at now (the same
// second the caller checked signedAt against). It reports a replay when the pair is still held,
// nonceMailboxFull when mailbox holds its share, noncePrefixOverShare when the cache is full and
// prefix holds more than its fair share, and nonceCacheFull when the cache is full and no prefix
// is over its share (or the hard ceiling is reached). Only nonceFresh records anything.
func (c *nonceCache) add(mailbox, prefix, nonce string, signedAt, now int64) nonceResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now)
	k := nonceKey{mailbox, nonce}
	if _, ok := c.entries[k]; ok {
		return nonceReplayed
	}
	if c.counts[mailbox] >= c.perMailbox {
		return nonceMailboxFull
	}
	if len(c.entries) >= c.max {
		if r := c.fullLocked(prefix); r != nonceFresh {
			return r
		}
	}
	e := &nonceEntry{key: k, prefix: prefix, expires: c.expiresAt(signedAt)}
	heap.Push(&c.order, e)
	c.entries[k] = e
	c.counts[mailbox]++
	c.prefixes[prefix]++
	return nonceFresh
}

// expiresAt is when a nonce signed at signedAt stops needing the cache: past it the time check
// alone refuses a replay.
func (c *nonceCache) expiresAt(signedAt int64) int64 { return signedAt + c.skew + 1 }

// fullLocked decides a new nonce from prefix while the cache holds max or more entries.
func (c *nonceCache) fullLocked(prefix string) nonceResult {
	if len(c.entries) >= c.max+c.max/4 {
		return nonceCacheFull
	}
	present := len(c.prefixes)
	if c.prefixes[prefix] == 0 {
		present++
	}
	share := c.max / present
	if c.prefixes[prefix]+1 > share {
		return noncePrefixOverShare
	}
	for _, n := range c.prefixes {
		if n > share {
			return nonceFresh
		}
	}
	return nonceCacheFull
}

func (c *nonceCache) removeLocked(e *nonceEntry) {
	heap.Remove(&c.order, e.index)
	delete(c.entries, e.key)
	if c.counts[e.key.mailbox]--; c.counts[e.key.mailbox] <= 0 {
		delete(c.counts, e.key.mailbox)
	}
	if c.prefixes[e.prefix]--; c.prefixes[e.prefix] <= 0 {
		delete(c.prefixes, e.prefix)
	}
}

// expireLocked drops entries whose last second has passed.
func (c *nonceCache) expireLocked(now int64) {
	for len(c.order) > 0 && c.order[0].expires < now {
		c.removeLocked(c.order[0])
	}
}

func (c *nonceCache) sweep() {
	now := c.clock.Now().Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now)
}

func (c *nonceCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// hub wakes long-polls in this process when something they wait for arrives.
type hub struct {
	mu      sync.Mutex
	chans   map[string]chan struct{}
	waiters map[string]int
}

func newHub() *hub {
	return &hub{chans: map[string]chan struct{}{}, waiters: map[string]int{}}
}

// watch returns a channel that closes at the next notify(key). Call it before reading the
// state, so an arrival between the read and the wait is never missed; call done when finished.
func (h *hub) watch(key string) (<-chan struct{}, func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.chans[key]
	if ch == nil {
		ch = make(chan struct{})
		h.chans[key] = ch
	}
	h.waiters[key]++
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.waiters[key]--; h.waiters[key] <= 0 {
				delete(h.waiters, key)
				if h.chans[key] == ch {
					delete(h.chans, key)
				}
			}
		})
	}
}

// notify wakes every watcher of key and returns how many there were.
func (h *hub) notify(key string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ch := h.chans[key]; ch != nil {
		close(ch)
		delete(h.chans, key)
	}
	return h.waiters[key]
}
