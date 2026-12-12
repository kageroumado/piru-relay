// Package push wakes a device when something arrives in its mailbox. A push carries no content
// and no identifier beyond the device's own token: it says only "something arrived".
//
// The Dispatcher coalesces arrivals per mailbox (at most one push per interval, and at most one
// per StrangerInterval for items from strangers) and hands each push to the Notifier for the
// token's platform. APNs and FCM notifiers exist; each is enabled
// only when its credentials are configured, and with neither the Dispatcher does nothing.
package push

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Platforms a device may register.
const (
	PlatformAPNs = "apns"
	PlatformFCM  = "fcm"
)

// Target is one registered device token.
type Target struct {
	Platform string
	Token    string
	Sandbox  bool   // APNs development environment; ignored by FCM
	Mailbox  string // the mailbox the token belongs to; the Dispatcher fills it in
}

// ErrUnregistered means the push service says the token is no longer valid; the relay forgets it.
var ErrUnregistered = errors.New("push: token rejected by the push service")

// Notifier sends one content-free push to one token.
type Notifier interface {
	Notify(ctx context.Context, t Target) error
}

// TokenStore is where the Dispatcher reads tokens and forgets rejected ones.
type TokenStore interface {
	PushTarget(mailbox string) (Target, bool, error)
	// PushTargets returns the registered token of every listed mailbox that has one.
	PushTargets(mailboxes []string) (map[string]Target, error)
	ClearPushToken(mailbox, token string) error
}

// Dispatcher coalesces arrivals per mailbox and sends pushes in the background.
type Dispatcher struct {
	store     TokenStore
	notifiers map[string]Notifier
	interval  time.Duration
	log       *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	sem    chan struct{}
	wg     sync.WaitGroup
	// strangerInterval is the least time between two wakes of one mailbox for items from
	// strangers (StrangerInterval; tests shorten it before the first arrival).
	strangerInterval time.Duration
	// queue carries arrival batches to the worker; queued counts batches not yet scheduled.
	queue  chan arrival
	queued sync.WaitGroup

	mu     sync.Mutex
	state  map[string]*mailboxState
	closed bool

	sent, failed, rejected, dropped atomic.Int64
}

type mailboxState struct {
	last    time.Time
	pending *time.Timer
	due     time.Time // when pending fires
	// strangerLast is when a push that carried a stranger's arrival last fired, and
	// strangerPending whether the pending push carries one.
	strangerLast    time.Time
	strangerPending bool
}

// arrival is one batch of mailboxes an item arrived for, and whether its sender was a stranger
// to them (a mailbox they have never sent to).
type arrival struct {
	mailboxes []string
	stranger  bool
}

// StrangerInterval is the least time between two wakes of one device for items from strangers.
// A stranger can send to any mailbox it can name, so without it any caller could wake a device
// every interval; peers (mailboxes the device has sent to) keep the short interval. The first
// stranger's item in a window wakes at once, later ones wait for the window's end.
const StrangerInterval = 5 * time.Minute

// NewDispatcher returns a Dispatcher over the given notifiers, keyed by platform. Nil notifiers
// are dropped; with none left, Arrived does nothing.
func NewDispatcher(store TokenStore, notifiers map[string]Notifier, interval time.Duration, log *slog.Logger) *Dispatcher {
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		store:     store,
		notifiers: map[string]Notifier{},
		interval:  interval,
		log:       log,
		ctx:       ctx,
		cancel:    cancel,
		sem:       make(chan struct{}, 16),
		state:     map[string]*mailboxState{},
		queue:     make(chan arrival, arrivalQueue),

		strangerInterval: StrangerInterval,
	}
	for p, n := range notifiers {
		if n != nil {
			d.notifiers[p] = n
		}
	}
	if d.Enabled() {
		d.wg.Add(1)
		go d.work()
	}
	return d
}

// arrivalQueue is how many arrival batches wait for the worker. A batch that finds the queue
// full is dropped: a push is a hint, and the device's own poll finds the item.
const arrivalQueue = 256

// Enabled reports whether any push service is configured.
func (d *Dispatcher) Enabled() bool { return len(d.notifiers) > 0 }

// Arrived queues the mailboxes an item just arrived for and returns at once; the caller is a
// request handler, so no store query runs on its path. The worker reads every token of the
// batch in one query, then schedules a push per mailbox: at once if it had none in the last
// interval, otherwise when the interval ends. Arrivals while a push is scheduled fold into it.
// A mailbox without a token for a configured service costs nothing beyond the batch query: no
// state, timer or slot.
func (d *Dispatcher) Arrived(mailboxes ...string) { d.arrived(false, mailboxes) }

// ArrivedFromStranger is Arrived for an item whose sender the mailboxes have never sent to: each
// is woken at most once per StrangerInterval for such items.
func (d *Dispatcher) ArrivedFromStranger(mailboxes ...string) { d.arrived(true, mailboxes) }

func (d *Dispatcher) arrived(stranger bool, mailboxes []string) {
	if !d.Enabled() || len(mailboxes) == 0 {
		return
	}
	batch := arrival{mailboxes: append([]string(nil), mailboxes...), stranger: stranger}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.queued.Add(1)
	d.mu.Unlock()
	select {
	case d.queue <- batch:
	default:
		d.queued.Done()
		d.dropped.Add(1)
	}
}

// Flush waits until every batch queued so far has been scheduled. Tests use it to observe the
// worker's effect.
func (d *Dispatcher) Flush() { d.queued.Wait() }

func (d *Dispatcher) work() {
	defer d.wg.Done()
	for {
		select {
		case batch := <-d.queue:
			d.schedule(batch)
			d.queued.Done()
		case <-d.ctx.Done():
			return
		}
	}
}

// schedule reads the tokens of batch in one query and sets a push for each mailbox that has a
// token for a configured service: when the interval since its last push ends, and for a
// stranger's arrival no sooner than StrangerInterval after the last push that carried one. An
// arrival folds into a push already pending, which a peer's arrival brings forward to its own
// time.
func (d *Dispatcher) schedule(batch arrival) {
	targets, err := d.store.PushTargets(batch.mailboxes)
	if err != nil {
		d.log.Error("push: reading tokens failed", "err", err)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	now := time.Now()
	for _, mailbox := range batch.mailboxes {
		t, ok := targets[mailbox]
		if !ok || d.notifiers[t.Platform] == nil {
			continue
		}
		st := d.state[mailbox]
		if st == nil {
			st = &mailboxState{}
			d.state[mailbox] = st
		}
		due := maxTime(now, st.last.Add(d.interval))
		if batch.stranger {
			st.strangerPending = true
			if !st.strangerLast.IsZero() {
				due = maxTime(due, st.strangerLast.Add(d.strangerInterval))
			}
		}
		if st.pending != nil {
			if !due.Before(st.due) || !st.pending.Stop() {
				continue
			}
			d.wg.Done()
		}
		st.due = due
		d.wg.Add(1)
		st.pending = time.AfterFunc(due.Sub(now), func() {
			defer d.wg.Done()
			d.fire(mailbox)
		})
	}
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (d *Dispatcher) fire(mailbox string) {
	d.mu.Lock()
	if st := d.state[mailbox]; st != nil {
		st.pending = nil
		st.last = time.Now()
		if st.strangerPending {
			st.strangerLast, st.strangerPending = st.last, false
		}
	}
	d.mu.Unlock()

	select {
	case d.sem <- struct{}{}:
		defer func() { <-d.sem }()
	case <-d.ctx.Done():
		return
	}
	t, ok, err := d.store.PushTarget(mailbox)
	if err != nil {
		d.log.Error("push: reading token failed", "err", err)
		return
	}
	if !ok {
		return
	}
	n := d.notifiers[t.Platform]
	if n == nil {
		return
	}
	t.Mailbox = mailbox
	ctx, cancel := context.WithTimeout(d.ctx, 15*time.Second)
	defer cancel()
	switch err := n.Notify(ctx, t); {
	case err == nil:
		d.sent.Add(1)
	case errors.Is(err, ErrUnregistered):
		d.rejected.Add(1)
		if err := d.store.ClearPushToken(mailbox, t.Token); err != nil {
			d.log.Error("push: forgetting rejected token failed", "err", err)
		}
	default:
		d.failed.Add(1)
		d.log.Warn("push: send failed", "platform", t.Platform, "err", err)
	}
}

// Sweep drops coalescing state for mailboxes with no push pending, none in the last interval and
// no stranger's push in the last StrangerInterval. What it keeps is bounded by the mailboxes with
// a token woken in the last StrangerInterval.
func (d *Dispatcher) Sweep() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	cutoff, strangerCutoff := now.Add(-d.interval), now.Add(-d.strangerInterval)
	for mb, st := range d.state {
		if st.pending == nil && st.last.Before(cutoff) && st.strangerLast.Before(strangerCutoff) {
			delete(d.state, mb)
		}
	}
}

// Counts returns pushes sent, failed, and refused for a dead token since start.
func (d *Dispatcher) Counts() (sent, failed, rejected int64) {
	return d.sent.Load(), d.failed.Load(), d.rejected.Load()
}

// Close cancels scheduled pushes, waits for in-flight ones, and stops the Dispatcher.
func (d *Dispatcher) Close() {
	d.mu.Lock()
	d.closed = true
	for _, st := range d.state {
		if st.pending != nil && st.pending.Stop() {
			st.pending = nil
			d.wg.Done()
		}
	}
	d.mu.Unlock()
	d.cancel()
	d.wg.Wait()
	for {
		select {
		case <-d.queue:
			d.queued.Done()
		default:
			return
		}
	}
}
