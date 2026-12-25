// Package relay is the Piru sync relay's HTTP service: an end-to-end encrypted mailbox that
// stores opaque sealed blobs for device mailboxes and deletes them once acknowledged.
package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kageroumado/piru-relay/internal/store"
	"github.com/kageroumado/piru-relay/wire"
)

// Limits are the contract's numbers; tests shrink some of them.
type Limits struct {
	ClockSkew       time.Duration // Piru-Time may differ from the relay's clock by at most this
	NonceCacheMax   int           // live nonces remembered at once; beyond it 503
	NonceMailboxMax int           // nonces one mailbox may hold at once; beyond it 429
	MaxWait         int           // seconds a long-poll may wait

	SendsPerMinute    int // per sending mailbox and per IP
	RequestsPerMinute int // per mailbox and per IP
	RequestBurst      int // requests at once before RequestsPerMinute applies; at most RequestsPerMinute
	// JoinLookupsPerMinute is the join requests of any kind per mailbox and per IP, as a burst
	// and per minute. One scanned join takes about 13 requests on one home network, and a second
	// device is often added right after the first; 60 covers both with margin, while guessing a
	// code online still costs a request per guess.
	JoinLookupsPerMinute int
	NewMailboxesPerHour  int // mailboxes one IP may create, as a burst and per hour

	// Disk. A send is refused with 503 when the database would pass StoreBudget or the file
	// system would keep less than MinFreeBytes free, and with 429 when its IP has stored
	// IPBytesPerDay today (its network gets four times that).
	StoreBudget   int64
	MinFreeBytes  int64
	IPBytesPerDay int64
	// ItemCharge is what each recipient of a send adds to the bytes it is charged, against the
	// IP's daily bytes and its network's share of storage: an item's rows and index entries
	// (the item, the recipient's counters and last id, the sender's peer) take about 620 bytes
	// whatever the blob's size, so a 1 KiB blob sent to 32 ids stores about 20 KiB.
	ItemCharge int64

	// Memory, in three pools that cannot starve each other, each waited on for up to HeavyWait
	// before a 503:
	//  - uploads: request bodies arriving, before their signature can be checked, at most
	//    UploadBudget bytes in all (reserved by Content-Length, or the body cap without one),
	//    UploadNetworkBytes per network and UploadsPerIP bodies at once per IP, waited for in
	//    arrival order. A body must arrive within UploadGrace plus its length at UploadMinRate
	//    bytes a second.
	//  - sends: SendConcurrency signed sends decoding and storing their blob, HeavyPerIP per IP.
	//  - inbox reads: InboxConcurrency signed reads holding a page of blobs, HeavyPerIP per IP,
	//    with HeavyIO to write it out.
	UploadBudget       int64
	UploadsPerIP       int
	UploadNetworkBytes int64
	UploadGrace        time.Duration
	UploadMinRate      int64
	SendConcurrency    int
	InboxConcurrency   int
	HeavyPerIP         int
	HeavyWait          time.Duration
	HeavyIO            time.Duration
	// Long-polls waiting at once, per mailbox, per IP (twice that per network) and in all; past
	// any, a request reads once, and answers 503 with Retry-After if nothing waits.
	PollsPerMailbox int
	PollsPerIP      int
	PollsTotal      int

	MaxRecipients   int
	MailboxMaxItems int
	MailboxMaxBytes int64
	// Of a mailbox's caps, what senders it has never sent to (strangers) may fill together, and
	// what strangers on one network (IPv6 /40, IPv4 /24) may fill. The rest is reserved for the
	// mailboxes it sends to.
	StrangerMaxItems int
	StrangerMaxBytes int64
	NetworkMaxItems  int
	NetworkMaxBytes  int64
	InboxMaxItems    int
	InboxMaxBytes    int64
	AckMaxIDs        int

	ItemTTL        time.Duration
	UnknownItemTTL time.Duration // for a recipient that has never made a request
	IdleTTL        time.Duration
	// PeerTTL is how long the relay remembers that one mailbox sent to another, which only
	// decides whose items count against the strangers' share: no longer than an item may wait.
	PeerTTL time.Duration

	JoinTTL         time.Duration
	JoinMaxMsgs     int
	JoinMaxMsgBytes int

	SendBodyMax  int64 // request body cap for POST /v1/send
	OtherBodyMax int64 // request body cap for every other request
}

// DefaultLimits are the values of relay protocol v1.
func DefaultLimits() Limits {
	return Limits{
		ClockSkew: 300 * time.Second,
		// A nonce is accepted only while its signed time is at most 300 s behind the clock and
		// 2 s ahead, and held until that time + 301 s, so it lives at most 303 s after it is
		// recorded. In 303 s the request limit (a burst of 120, then 10 a second) lets one
		// mailbox, IPv4 address or IPv6 /48 make at most 120 + 3,030 = 3,150 authenticated
		// requests, and one network (IPv4 /24, IPv6 /40) four times that, 12,600. The
		// per-mailbox cap sits just above the first, so it binds only if the limits change.
		// Filling the 131,072 entries therefore takes about 11 networks at their full rate, and
		// even then only networks over their fair share get 429; 503 needs every network at or
		// under its share with the cache full. An entry costs about 260 bytes, so the hard
		// ceiling of 1.25× the cap is ~43 MB. Live entries are never evicted, since evicting
		// one would reopen its replay.
		NonceCacheMax:   1 << 17,
		NonceMailboxMax: 3_500,
		MaxWait:         25,

		SendsPerMinute:       120,
		RequestsPerMinute:    600,
		RequestBurst:         120,
		JoinLookupsPerMinute: 60,
		NewMailboxesPerHour:  30,

		// Sized for a small host with about 25 GB of disk; cmd/piru-relay sets both from
		// -store-budget and -min-free.
		StoreBudget:   6 << 30,
		MinFreeBytes:  4 << 30,
		IPBytesPerDay: 256 << 20,
		ItemCharge:    1 << 10,

		// Peak: 24 MiB of arriving bodies, 8 sends decoding (~3.5 MB each beyond the body: the
		// JSON string, the blob, SQLite's copy) and 8 inbox pages of up to 4 MiB: about 90 MB.
		// With long-polls and the nonce cache, the whole worst case is ~240 MB (README).
		// A 1.4 MB body may take 5 s + 21 s to arrive.
		UploadBudget: 24 << 20,
		UploadsPerIP: 2,
		// Two full send bodies, or many small ones: filling the pool takes eight networks.
		UploadNetworkBytes: 3 << 20,
		UploadGrace:        5 * time.Second,
		UploadMinRate:      64 << 10,
		SendConcurrency:    8,
		InboxConcurrency:   8,
		HeavyPerIP:         2,
		HeavyWait:          5 * time.Second,
		HeavyIO:            20 * time.Second,
		// A waiting long-poll costs ~20 KB (goroutine, buffers, request), so 4,096 is ~80 MB.
		PollsPerMailbox: 4,
		PollsPerIP:      64,
		PollsTotal:      4096,

		MaxRecipients:    32,
		MailboxMaxItems:  20_000,
		MailboxMaxBytes:  256 << 20,
		StrangerMaxItems: 10_000,
		StrangerMaxBytes: 128 << 20,
		NetworkMaxItems:  5_000,
		NetworkMaxBytes:  64 << 20,
		InboxMaxItems:    64,
		InboxMaxBytes:    4 << 20,
		AckMaxIDs:        1024,

		ItemTTL:        30 * 24 * time.Hour,
		UnknownItemTTL: 24 * time.Hour,
		IdleTTL:        90 * 24 * time.Hour,
		PeerTTL:        30 * 24 * time.Hour,

		JoinTTL:         10 * time.Minute,
		JoinMaxMsgs:     8,
		JoinMaxMsgBytes: 16 << 10,

		// A 1 MiB blob is 1,398,102 base64 characters; 32 recipient ids and the JSON around
		// them add under 2 KiB.
		SendBodyMax:  1_400_000 + 4096,
		OtherBodyMax: 64 << 10,
	}
}

// Pusher is told when an item arrives for a mailbox that has no long-poll waiting: through
// ArrivedFromStranger when the mailbox has not sent to the item's sender, which may wake it
// less often.
type Pusher interface {
	Arrived(mailboxes ...string)
	ArrivedFromStranger(mailboxes ...string)
}

// Options configure a Server.
type Options struct {
	Store  *store.Store
	Clock  Clock
	Limits Limits
	// ClientIPHeader names the request header in which a trusted reverse proxy passes the
	// caller's address (X-Forwarded-For, CF-Connecting-IP). Empty means the socket peer is the
	// caller.
	ClientIPHeader string
	// Hosts are the names clients reach this relay by, each as wire.CanonicalHost spells it. A
	// request signed for one of them (auth v2) is accepted; with none, no v2 request is.
	Hosts []string
	// AuthV1 also accepts requests signed without a host (auth v1). Such a signature verifies
	// on every relay that accepts v1, so it is for clients older than v2 only.
	AuthV1 bool
	// WebOrigins are the origins whose pages may use this relay from a browser, each as
	// CanonicalOrigin spells it, or AnyOrigin for every site. With none, no page can send a
	// signed request.
	WebOrigins []string
	Pusher     Pusher
	Logger     *slog.Logger
	// FreeBytes reports the space left on the data directory's file system; nil skips the
	// MinFreeBytes check.
	FreeBytes func() (int64, error)
}

// Server is the relay's http.Handler.
type Server struct {
	store    *store.Store
	clock    Clock
	lim      Limits
	ipHeader string
	hosts    []string
	authV1   bool
	origins  webOrigins
	pusher   Pusher
	log      *slog.Logger
	free     func() (int64, error)
	// started is when this process began. Its nonce cache is empty, so a request signed before
	// then (+ futureMargin) could be a replay of one the previous process accepted, and is
	// refused.
	started int64
	// tagKey keys networkTag; it lives in memory only.
	tagKey [32]byte

	mux           *http.ServeMux
	hub           *hub
	nonces        *nonceCache
	ipReq         ipLimiter
	ipSend        ipLimiter
	mbReq         *limiter
	mbSend        *limiter
	ipJoin        ipLimiter
	mbJoin        *limiter
	ipNew         ipLimiter
	ipDay         *dailyBytes
	uploads       *slots
	sendSlots     *slots
	inboxSlots    *slots
	polls         *slots
	lastSafetyNet time.Time

	stats   counters
	refused [refusalCount]atomic.Int64
}

type counters struct {
	requests, authFailures, sends, delivered, acked, joins, errors atomic.Int64
	// authV1 counts accepted requests signed without a host: when it stays at zero, no client
	// older than v2 is left and AuthV1 can be turned off.
	authV1 atomic.Int64
	// web counts requests from pages at an allowed origin, preflights included.
	web atomic.Int64
	// headerUnread counts requests whose configured client-address header was absent or held
	// no address: those callers all share the proxy's own rate-limit key.
	headerUnread atomic.Int64
}

// refusal is why a request was answered 429 or 503. Counted per reason, with no identifiers, so
// the stats line shows which limit legitimate users (say, many behind one CGNAT address) hit.
type refusal int

const (
	refusedNone         refusal = iota // not refused
	refusedIPRate                      // 429: the IP's or network's request rate
	refusedRate                        // 429: the mailbox's rate, or the endpoint's (send, join)
	refusedNewMailbox                  // 429: the IP's new-mailbox budget
	refusedNonceShare                  // 429: the mailbox's or network's share of the nonce cache
	refusedDailyBytes                  // 429: the IP's or network's bytes for the day
	refusedClock                       // 401 "clock": Piru-Time too far from the relay's clock
	refusedRestarting                  // 503: signed before this process started
	refusedNonceFull                   // 503: the nonce cache is full
	refusedUploads                     // 503: the upload pool
	refusedSends                       // 503: the send pool
	refusedInbox                       // 503: the inbox pool
	refusedPolls                       // 503: no long-poll slot and nothing waiting
	refusedStoreBudget                 // 503: StoreBudget or the free-disk floor
	refusedNetworkShare                // 503: the network's share of contended storage
	refusalCount
)

var refusalNames = [refusalCount]string{
	"", "refused_ip_rate", "refused_rate", "refused_new_mailbox", "refused_nonce_share",
	"refused_daily_bytes", "refused_clock", "refused_restarting", "refused_nonce_full",
	"refused_uploads", "refused_sends", "refused_inbox", "refused_polls", "refused_store_budget",
	"refused_network_share",
}

// New returns a Server.
func New(o Options) *Server {
	if o.Clock == nil {
		o.Clock = SystemClock{}
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	lim := o.Limits
	burst := min(lim.RequestBurst, lim.RequestsPerMinute)
	if burst <= 0 {
		burst = lim.RequestsPerMinute
	}
	s := &Server{
		store: o.Store, clock: o.Clock, lim: lim, ipHeader: o.ClientIPHeader,
		hosts: o.Hosts, authV1: o.AuthV1, origins: newWebOrigins(o.WebOrigins),
		pusher: o.Pusher, log: o.Logger, free: o.FreeBytes,
		started:    o.Clock.Now().Unix(),
		mux:        http.NewServeMux(),
		hub:        newHub(),
		nonces:     newNonceCache(o.Clock, lim.ClockSkew, lim.NonceCacheMax, lim.NonceMailboxMax),
		ipReq:      newIPLimiter(o.Clock, burst, float64(lim.RequestsPerMinute)),
		ipSend:     newIPLimiter(o.Clock, lim.SendsPerMinute, float64(lim.SendsPerMinute)),
		mbReq:      newBurstLimiter(o.Clock, burst, float64(lim.RequestsPerMinute)),
		mbSend:     newLimiter(o.Clock, lim.SendsPerMinute),
		ipJoin:     newIPLimiter(o.Clock, lim.JoinLookupsPerMinute, float64(lim.JoinLookupsPerMinute)),
		mbJoin:     newLimiter(o.Clock, lim.JoinLookupsPerMinute),
		ipNew:      newIPLimiter(o.Clock, lim.NewMailboxesPerHour, float64(lim.NewMailboxesPerHour)/60),
		ipDay:      newDailyBytes(o.Clock, lim.IPBytesPerDay),
		uploads:    newSlots(max(lim.UploadBudget, lim.SendBodyMax)),
		sendSlots:  newSlots(int64(lim.SendConcurrency)),
		inboxSlots: newSlots(int64(lim.InboxConcurrency)),
		polls:      newSlots(int64(lim.PollsTotal)),
	}
	_, _ = rand.Read(s.tagKey[:])
	s.mux.HandleFunc("GET /v1/health", s.health)
	s.mux.Handle("POST /v1/send", s.authed(lim.SendBodyMax, s.sendLimit, s.send))
	s.mux.Handle("GET /v1/inbox", s.authed(lim.OtherBodyMax, nil, s.inbox))
	s.mux.Handle("POST /v1/ack", s.authed(lim.OtherBodyMax, nil, s.ack))
	s.mux.Handle("PUT /v1/push", s.authed(lim.OtherBodyMax, nil, s.putPush))
	s.mux.Handle("DELETE /v1/push", s.authed(lim.OtherBodyMax, nil, s.deletePush))
	s.mux.Handle("DELETE /v1/mailbox", s.authed(lim.OtherBodyMax, nil, s.deleteMailbox))
	s.mux.Handle("POST /v1/join/{slot}", s.authed(lim.OtherBodyMax, s.joinLimit, s.joinPost))
	s.mux.Handle("GET /v1/join/{slot}", s.authed(lim.OtherBodyMax, s.joinLimit, s.joinRead))
	s.mux.Handle("DELETE /v1/join/{slot}", s.authed(lim.OtherBodyMax, s.joinLimit, s.joinSpend))
	return s
}

// ServeHTTP applies the per-IP request limit and routes. A page at an allowed origin can read
// every answer, a refusal included.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.stats.requests.Add(1)
	w.Header().Set("Cache-Control", "no-store")
	fromPage := s.origins.allow(w, r)
	if fromPage {
		s.stats.web.Add(1)
	}
	if s.ipHeader != "" {
		if _, ok := s.headerAddr(r); !ok {
			s.stats.headerUnread.Add(1)
		}
	}
	// Answered before the limit: a browser shows a refused preflight to its page as a network
	// failure with no status, so the refusal goes on the request that follows, where the page
	// can read it. The answer is fixed and reads nothing.
	if fromPage && isPreflight(r) {
		answerPreflight(w)
		return
	}
	if !s.ipReq.allow(s.clientKeys(r)) {
		s.tooMany(w, refusedIPRate)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// clientKeys are the rate-limit keys for the caller. The narrow key is the IPv4 address or the
// IPv6 /48, the largest block one site is normally given, so rotating addresses inside it buys
// nothing. The wide key is the caller's network: the IPv4 /24 or the IPv6 /40, so a provider
// handing out many addresses or /48s does not multiply a budget. Network shares (stored bytes,
// kept nonces, strangers' items) are charged to the wide key.
func (s *Server) clientKeys(r *http.Request) ipKeys {
	addr, ok := s.clientAddr(r)
	if !ok {
		return ipKeys{narrow: "invalid", wide: "invalid"}
	}
	narrow, wide := addr.String(), 24
	if addr.Is6() {
		p48, _ := addr.Prefix(48)
		narrow, wide = p48.String(), 40
	}
	p, _ := addr.Prefix(wide)
	return ipKeys{narrow: narrow, wide: p.String()}
}

// clientAddr is the caller's address. Behind a reverse proxy the socket peer is always the
// proxy, so the address comes from the header the proxy sets (Options.ClientIPHeader): its last
// entry, the one the nearest proxy wrote, since a client can send the earlier ones itself.
// Without a configured header every such header is ignored and the socket peer is the caller,
// as it is for a request whose header is absent or holds no address.
func (s *Server) clientAddr(r *http.Request) (netip.Addr, bool) {
	var addr netip.Addr
	if s.ipHeader != "" {
		addr, _ = s.headerAddr(r)
	}
	if !addr.IsValid() {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			return netip.Addr{}, false
		}
		addr = a
	}
	return addr.Unmap(), true
}

// headerAddr reads the last address of the configured client-address header.
func (s *Server) headerAddr(r *http.Request) (netip.Addr, bool) {
	lines := r.Header.Values(s.ipHeader)
	if len(lines) == 0 {
		return netip.Addr{}, false
	}
	last := lines[len(lines)-1]
	if i := strings.LastIndexByte(last, ','); i >= 0 {
		last = last[i+1:]
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(last))
	return addr, err == nil
}

// request is an authenticated request as a handler sees it.
type request struct {
	mailbox string
	body    []byte
	now     time.Time
	ip      ipKeys
	network int64 // networkTag of the caller
	// releaseUpload gives the body's upload reservation back; idempotent, and called by authed
	// when the handler returns.
	releaseUpload func()
}

type handler func(w http.ResponseWriter, r *http.Request, req *request)

// rateCheck spends an endpoint's own rate budget for mailbox and ip, reporting false when
// either is exhausted.
type rateCheck func(mailbox string, ip ipKeys) bool

// sendLimit is the send budget: per sending mailbox and per IP.
func (s *Server) sendLimit(mailbox string, ip ipKeys) bool {
	return s.mbSend.allow(mailbox) && s.ipSend.allow(ip)
}

// joinLimit is the join lookup budget, per mailbox and per IP. Every join request counts, an
// unknown slot included, so guessing codes online costs a request each.
func (s *Server) joinLimit(mailbox string, ip ipKeys) bool {
	return s.mbJoin.allow(mailbox) && s.ipJoin.allow(ip)
}

// authed verifies the contract's Ed25519 request signature before calling next. Everything the
// headers alone can rule out is refused before a byte of the body is read:
//
//  1. the four Piru headers are present once each and well formed, and the key is a point of
//     large order (smallOrder). A request with Piru-Host is v2: the header is there once and
//     names one of this relay's Hosts (401 "host" otherwise). The request's own Host header
//     plays no part, since whoever replays a request chooses it and a proxy may rewrite it. A
//     request without Piru-Host is v1, accepted only with AuthV1;
//  2. Piru-Time is at most ClockSkew behind the relay's clock and at most futureMargin ahead
//     of it (401 "clock" with Piru-Server-Time otherwise), and later than this process's start
//     + futureMargin (503 with Retry-After otherwise). Together these cover replays across a
//     restart: the previous process accepted nothing signed after its last second +
//     futureMargin, and this one accepts nothing signed before that;
//  3. a declared Content-Length is within bodyMax (413 beyond it);
//  4. a body's bytes fit the upload pool within HeavyWait (503 otherwise; see acquireUpload),
//     and it gets a read deadline for its length.
//
// Only then:
//
//  5. the body is read, capped at bodyMax (413 beyond it, for a body sent without a length); its
//     upload reservation stays held until the handler takes a send slot, starts a long-poll or
//     returns (request.releaseUpload);
//  6. the signature verifies over wire.SigningStringV2 (v2) or wire.SigningString (v1);
//  7. Piru-Time is still within ClockSkew after the body arrived;
//  8. the mailbox is within its request rate and limit (the endpoint's own rate check) passes,
//     before anything is recorded;
//  9. the nonce is not held for this mailbox (recorded only after 6 passes, so a forged request
//     cannot spend someone else's nonce or fill the cache; see nonceCache for how long);
//  10. its last use is recorded, creating the mailbox if the IP may create one (429 otherwise).
func (s *Server) authed(bodyMax int64, limit rateCheck, next handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := s.clock.Now()
		// A refusal before the body is read also closes the connection, so net/http does not
		// drain the unread body to keep it alive.
		refuse := func(status int, msg string) {
			if r.ContentLength != 0 {
				w.Header().Set("Connection", "close")
			}
			if status == http.StatusUnauthorized {
				s.stats.authFailures.Add(1)
			}
			writeError(w, status, msg)
		}
		key, ok := s.header(r, wire.HeaderKey)
		ts, ok2 := s.header(r, wire.HeaderTime)
		nonce, ok3 := s.header(r, wire.HeaderNonce)
		sigText, ok4 := s.header(r, wire.HeaderSignature)
		if !ok || !ok2 || !ok3 || !ok4 {
			refuse(http.StatusUnauthorized, "unauthorized")
			return
		}
		signedHost, v2 := "", len(r.Header.Values(wire.HeaderHost)) > 0
		if v2 {
			var one bool
			if signedHost, one = s.header(r, wire.HeaderHost); !one || !s.answersTo(signedHost) {
				refuse(http.StatusUnauthorized, "host")
				return
			}
		} else if !s.authV1 {
			refuse(http.StatusUnauthorized, "unauthorized")
			return
		}
		pub, err := wire.DecodeLen(key, wire.PublicKeyLen)
		if err != nil || smallOrder(pub) {
			refuse(http.StatusUnauthorized, "unauthorized")
			return
		}
		if _, err := wire.DecodeLen(nonce, wire.NonceLen); err != nil {
			refuse(http.StatusUnauthorized, "unauthorized")
			return
		}
		sig, err := wire.DecodeLen(sigText, wire.SignatureLen)
		if err != nil {
			refuse(http.StatusUnauthorized, "unauthorized")
			return
		}
		t, ok := parseUnix(ts)
		if !ok {
			refuse(http.StatusUnauthorized, "unauthorized")
			return
		}
		if now.Unix()-t > int64(s.lim.ClockSkew/time.Second) || t-now.Unix() > futureMargin {
			w.Header().Set(wire.HeaderServerTime, strconv.FormatInt(now.Unix(), 10))
			s.refused[refusedClock].Add(1)
			refuse(http.StatusUnauthorized, "clock")
			return
		}
		if t <= s.started+futureMargin {
			w.Header().Set("Retry-After", strconv.FormatInt(s.started+futureMargin-t+1, 10))
			s.refused[refusedRestarting].Add(1)
			refuse(http.StatusServiceUnavailable, "restarting")
			return
		}
		target := r.RequestURI
		if len(target) == 0 || target[0] != '/' {
			refuse(http.StatusUnauthorized, "unauthorized")
			return
		}
		if r.ContentLength > bodyMax {
			refuse(http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		ip := s.clientKeys(r)
		releaseUpload := func() {}
		if r.ContentLength != 0 {
			release, ok := s.acquireUpload(w, r, ip, bodyMax)
			if !ok {
				s.refused[refusedUploads].Add(1)
				refuse(http.StatusServiceUnavailable, "busy")
				return
			}
			releaseUpload = release
		}
		// The upload reservation counts the body's bytes for as long as they wait in memory on
		// something other than this request's own work: verification and the rate checks run
		// under it, send hands it over once it holds a send slot (whose concurrency then bounds
		// the bodies held), a long-poll gives it up before waiting, and every other handler
		// keeps it until it returns.
		releaseUpload = sync.OnceFunc(releaseUpload)
		defer releaseUpload()
		body, err := readBody(w, r, bodyMax)
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				writeError(w, http.StatusRequestEntityTooLarge, "body too large")
				return
			}
			writeError(w, http.StatusBadRequest, "unreadable body")
			return
		}
		signed := wire.SigningString(r.Method, target, ts, nonce, body)
		if v2 {
			signed = wire.SigningStringV2(r.Method, target, ts, nonce, signedHost, body)
		}
		if !ed25519.Verify(ed25519.PublicKey(pub), signed, sig) {
			s.unauthorized(w)
			return
		}
		// The body may have taken a while to arrive. Check the time again with the clock the
		// nonce cache uses, so a replay cannot pass the header check, send its body slowly, and
		// be recorded after the original's nonce has expired.
		now = s.clock.Now()
		if now.Unix()-t > int64(s.lim.ClockSkew/time.Second) {
			w.Header().Set(wire.HeaderServerTime, strconv.FormatInt(now.Unix(), 10))
			s.refused[refusedClock].Add(1)
			writeError(w, http.StatusUnauthorized, "clock")
			return
		}
		mailbox := wire.MailboxID(ed25519.PublicKey(pub))
		// Every rate limit runs before the nonce is recorded, so a limited request takes no
		// space in the nonce cache. (The per-IP request limit already ran in ServeHTTP.)
		if !s.mbReq.allow(mailbox) || (limit != nil && !limit(mailbox, ip)) {
			s.tooMany(w, refusedRate)
			return
		}
		switch s.nonces.add(mailbox, ip.wide, nonce, t, now.Unix()) {
		case nonceReplayed:
			s.unauthorized(w)
			return
		case nonceMailboxFull, noncePrefixOverShare:
			s.tooMany(w, refusedNonceShare)
			return
		case nonceCacheFull:
			s.refused[refusedNonceFull].Add(1)
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusServiceUnavailable, "busy")
			return
		}
		err = s.store.Touch(mailbox, now.Unix(), func() bool { return s.ipNew.allow(ip) })
		if errors.Is(err, store.ErrNewMailboxRefused) {
			s.tooMany(w, refusedNewMailbox)
			return
		}
		if err != nil {
			s.internal(w, "touch", err)
			return
		}
		if !v2 {
			s.stats.authV1.Add(1)
		}
		next(w, r, &request{
			mailbox: mailbox, body: body, now: now, ip: ip, network: s.networkTag(ip), releaseUpload: releaseUpload,
		})
	})
}

// networkTag is the caller's network (its wide key) as a number keyed by this process's tagKey,
// so the store can count items per network without the network itself being written down. A
// restart draws a new key, and the tags of items already waiting match no new caller.
func (s *Server) networkTag(ip ipKeys) int64 {
	m := hmac.New(sha256.New, s.tagKey[:])
	m.Write([]byte(ip.wide))
	return int64(binary.BigEndian.Uint64(m.Sum(nil)) >> 1)
}

// futureMargin is how far ahead of the relay's clock a request may be signed: enough for
// ordinary jitter between two synchronized clocks. A client further ahead is told the relay's
// time and corrects for it.
const futureMargin = 2

// uploadsHeld is the bytes reserved by bodies still arriving.
func (s *Server) uploadsHeld() int64 {
	s.uploads.mu.Lock()
	defer s.uploads.mu.Unlock()
	return s.uploads.held
}

// ipCaps are the per-holder caps of a pool for a caller at ip: perIP for its address or /48,
// twice that for its network.
func ipCaps(ip ipKeys, perIP int) []slotCap {
	return []slotCap{{key: "n:" + ip.narrow, cap: int64(perIP)}, {key: "w:" + ip.wide, cap: int64(perIP) * 2}}
}

// acquireUpload reserves an arriving body's bytes in the upload pool and sets its read deadline.
// The body cannot be authenticated before it has arrived (the signature covers its hash), so
// this pool is the one an unauthenticated caller can hold, and it holds nothing else: a send's
// decode and store need a send slot, taken only after the signature verifies. A body sent
// without a length reserves bodyMax. On failure it sets Retry-After.
func (s *Server) acquireUpload(w http.ResponseWriter, r *http.Request, ip ipKeys, bodyMax int64) (func(), bool) {
	size := r.ContentLength
	if size < 0 {
		size = bodyMax
	}
	release, ok := s.uploads.acquire(r.Context(), s.lim.HeavyWait, size,
		slotCap{key: "n:" + ip.narrow, cap: int64(s.lim.UploadsPerIP)},
		slotCap{key: "w:" + ip.wide, cap: s.lim.UploadNetworkBytes, weighted: true})
	if !ok {
		w.Header().Set("Retry-After", "5")
		return nil, false
	}
	allowed := s.lim.UploadGrace
	if s.lim.UploadMinRate > 0 {
		allowed += time.Duration(size) * time.Second / time.Duration(s.lim.UploadMinRate)
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(allowed))
	return release, true
}

// acquireSlot takes a slot of pool (sends or inbox reads, both after authentication) for a
// caller at ip within HeavyWait. On failure it sets Retry-After.
func (s *Server) acquireSlot(w http.ResponseWriter, r *http.Request, pool *slots, ip ipKeys) (func(), bool) {
	release, ok := pool.acquire(r.Context(), s.lim.HeavyWait, 1, ipCaps(ip, s.lim.HeavyPerIP)...)
	if !ok {
		w.Header().Set("Retry-After", "5")
		return nil, false
	}
	return release, true
}

// answerWithin gives the answer HeavyIO to be written, from now: set once the store's work is
// done, so a slow store never eats the time to answer, and a slow reader cannot keep a slot for
// the server's whole write timeout.
func (s *Server) answerWithin(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.lim.HeavyIO))
}

// readBody reads the request body into one buffer sized from Content-Length, or bodyMax
// without one, so a body costs its length once (the upload pool's reservation) and never the
// doubling of a growing buffer.
func readBody(w http.ResponseWriter, r *http.Request, bodyMax int64) ([]byte, error) {
	size := r.ContentLength
	if size < 0 {
		size = bodyMax
	}
	buf := make([]byte, size+1)
	n, err := io.ReadFull(http.MaxBytesReader(w, r.Body, bodyMax), buf)
	switch {
	case err == nil:
		return nil, errors.New("body longer than its Content-Length")
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		if r.ContentLength >= 0 && int64(n) != r.ContentLength {
			return nil, err
		}
		return buf[:n], nil
	}
	return nil, err
}

// header returns the single value of name; a missing or repeated header is refused.
func (s *Server) header(r *http.Request, name string) (string, bool) {
	v := r.Header.Values(name)
	if len(v) != 1 || v[0] == "" {
		return "", false
	}
	return v[0], true
}

// parseUnix accepts plain decimal seconds: digits only, no sign, no leading zero.
func parseUnix(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 12 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}

// answersTo reports whether host, as a request sent it in Piru-Host, is one of this relay's
// names. The comparison is exact: clients send the canonical spelling.
func (s *Server) answersTo(host string) bool {
	for _, h := range s.hosts {
		if h == host {
			return true
		}
	}
	return false
}

// health says which protocol version this relay speaks, which release it is, which signature
// versions it accepts and which names it answers to, so a person setting a relay up sees a wrong
// -host before the first refused request. It is a
// diagnosis and never an input to signing: the answer is unauthenticated and written by the
// relay, so a client signs for the address it dialed whatever this says, and never signs v1
// because a relay left 2 out.
func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	answer := struct {
		Version int      `json:"version"`
		Release string   `json:"release"`
		Auth    []int    `json:"auth"`
		Hosts   []string `json:"hosts,omitempty"`
	}{Version: wire.ProtocolVersion, Release: Release, Auth: []int{}, Hosts: s.hosts}
	if s.authV1 {
		answer.Auth = append(answer.Auth, 1)
	}
	if len(s.hosts) > 0 {
		answer.Auth = append(answer.Auth, 2)
	}
	writeJSON(w, http.StatusOK, answer)
}

// decodeJSON decodes exactly one JSON object with no unknown fields and nothing after it.
func decodeJSON(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// query parses the raw query strictly: only the allowed keys, each at most once.
func query(r *http.Request, allowed ...string) (url.Values, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, false
	}
	for k, v := range q {
		ok := false
		for _, a := range allowed {
			if k == a {
				ok = true
			}
		}
		if !ok || len(v) != 1 {
			return nil, false
		}
	}
	return q, true
}

// intParam reads q[name] as a decimal in [lo, hi], or def when absent.
func intParam(q url.Values, name string, lo, hi, def int) (int, bool) {
	if _, present := q[name]; !present {
		return def, true
	}
	v, ok := parseUnix(q.Get(name))
	if !ok || v < int64(lo) || v > int64(hi) {
		return 0, false
	}
	return int(v), true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) unauthorized(w http.ResponseWriter) {
	s.stats.authFailures.Add(1)
	writeError(w, http.StatusUnauthorized, "unauthorized")
}

// busy answers 503 with a short Retry-After: a pool was full.
func (s *Server) busy(w http.ResponseWriter, reason refusal) {
	s.refused[reason].Add(1)
	w.Header().Set("Retry-After", "5")
	writeError(w, http.StatusServiceUnavailable, "busy")
}

func (s *Server) tooMany(w http.ResponseWriter, reason refusal) {
	s.refused[reason].Add(1)
	w.Header().Set("Retry-After", "60")
	writeError(w, http.StatusTooManyRequests, "rate limited")
}

// internal answers 500 and logs the operation and error. Store errors come from parameterized
// SQL and never contain the mailbox ids, tokens or blobs bound into it.
func (s *Server) internal(w http.ResponseWriter, op string, err error) {
	s.stats.errors.Add(1)
	s.log.Error("request failed", "op", op, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

// sweeper is a Pusher that keeps per-mailbox state to drop now and then.
type sweeper interface{ Sweep() }

// safetyNetInterval is how often Sweep also runs the store's whole-table safety net.
const safetyNetInterval = time.Hour

// Sweep runs one janitor pass: store expiry, then the in-memory caches and the pusher's state;
// and, once an hour, the store's safety net.
func (s *Server) Sweep() (store.Expired, error) {
	now := s.clock.Now()
	e, err := s.store.Expire(now.Unix(), store.Retention{
		IdleTTL:   int64(s.lim.IdleTTL / time.Second),
		PeerTTL:   int64(s.lim.PeerTTL / time.Second),
		JoinGrace: int64(s.lim.JoinTTL / time.Second),
	})
	if err == nil && now.Sub(s.lastSafetyNet) >= safetyNetInterval {
		s.lastSafetyNet = now
		var orphans int64
		if orphans, err = s.store.SafetyNet(now.UnixMicro()); orphans > 0 {
			s.log.Warn("janitor: removed blobs without items", "blobs", orphans)
		}
	}
	s.nonces.sweep()
	s.ipReq.sweep()
	s.ipSend.sweep()
	s.mbReq.sweep()
	s.mbSend.sweep()
	s.ipJoin.sweep()
	s.mbJoin.sweep()
	s.ipNew.sweep()
	if sw, ok := s.pusher.(sweeper); ok {
		sw.Sweep()
	}
	return e, err
}

// RunJanitor calls Sweep every interval until ctx ends.
func (s *Server) RunJanitor(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e, err := s.Sweep()
			if err != nil {
				s.log.Error("janitor failed", "err", err)
				continue
			}
			if e.Items+e.Mailboxes+e.JoinSlots > 0 {
				s.log.Info("janitor", "expired_items", e.Items, "idle_mailboxes", e.Mailboxes, "join_slots", e.JoinSlots)
			}
		}
	}
}

// LogStats writes one line of aggregate counts: no identifiers, only totals.
func (s *Server) LogStats() {
	t, err := s.store.Totals()
	if err != nil {
		s.log.Error("stats failed", "err", err)
		return
	}
	attrs := []any{
		"requests", s.stats.requests.Load(),
		"auth_failures", s.stats.authFailures.Load(),
		"auth_v1", s.stats.authV1.Load(),
		"web", s.stats.web.Load(),
		"sends", s.stats.sends.Load(),
		"delivered", s.stats.delivered.Load(),
		"acked", s.stats.acked.Load(),
		"join_posts", s.stats.joins.Load(),
		"errors", s.stats.errors.Load(),
		"mailboxes", t.Mailboxes,
		"items", t.Items,
		"blobs", t.Blobs,
		"charged_bytes", t.ChargedBytes,
		"join_slots", t.JoinSlots,
		"rate_keys", s.ipReq.size() + s.mbReq.size(),
		"nonces", s.nonces.size(),
		"client_ip_header_unread", s.stats.headerUnread.Load(),
	}
	for r := refusedNone + 1; r < refusalCount; r++ {
		attrs = append(attrs, refusalNames[r], s.refused[r].Load())
	}
	s.log.Info("stats", attrs...)
}
