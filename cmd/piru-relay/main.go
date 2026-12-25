// Command piru-relay runs the Piru sync relay: an end-to-end encrypted mailbox for Piru devices.
//
// Every flag can also be set through the environment variable named in its help text; a flag on
// the command line wins.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kageroumado/piru-relay/internal/push"
	"github.com/kageroumado/piru-relay/internal/relay"
	"github.com/kageroumado/piru-relay/internal/store"
	"github.com/kageroumado/piru-relay/wire"
)

func envString(name, def string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}

// envBool is the boolean in the environment variable name, or def when it is unset.
func envBool(name string, def bool) (bool, error) {
	v, ok := os.LookupEnv(name)
	if !ok {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("$%s: %w", name, err)
	}
	return b, nil
}

// envDuration is the duration in the environment variable name, or def when it is unset.
func envDuration(name string, def time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(name)
	if !ok {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("$%s: %w", name, err)
	}
	return d, nil
}

// byteSize is a flag value in bytes, written as a whole number with an optional KiB, MiB or GiB.
type byteSize int64

func parseByteSize(s string) (byteSize, error) {
	units := []struct {
		suffix string
		factor int64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"", 1}}
	for _, u := range units {
		if digits, ok := strings.CutSuffix(s, u.suffix); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(digits), 10, 64)
			if err != nil || n < 0 || n > (1<<62)/u.factor {
				break
			}
			return byteSize(n * u.factor), nil
		}
	}
	return 0, fmt.Errorf("%q is not a size such as 512MiB or 6GiB", s)
}

func (b *byteSize) Set(s string) error {
	v, err := parseByteSize(s)
	if err == nil {
		*b = v
	}
	return err
}

func (b byteSize) String() string {
	for _, u := range []struct {
		suffix string
		factor byteSize
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}} {
		if b >= u.factor && b%u.factor == 0 {
			return strconv.FormatInt(int64(b/u.factor), 10) + u.suffix
		}
	}
	return strconv.FormatInt(int64(b), 10)
}

// envByteSize is the size in the environment variable name, or def when it is unset.
func envByteSize(name string, def int64) (byteSize, error) {
	v, ok := os.LookupEnv(name)
	if !ok {
		return byteSize(def), nil
	}
	b, err := parseByteSize(v)
	if err != nil {
		return 0, fmt.Errorf("$%s: %w", name, err)
	}
	return b, nil
}

type config struct {
	listen         string
	dataDir        string
	clientIPHeader string
	hosts          []string
	authV1         bool
	webOrigins     []string
	storeBudget    byteSize
	minFree        byteSize
	statsInterval  time.Duration
	apns           push.APNsConfig
	fcmAccount     string
}

func parseConfig(args []string) (config, error) {
	var c config
	fs := flag.NewFlagSet("piru-relay", flag.ContinueOnError)
	fs.StringVar(&c.listen, "listen", envString("PIRU_RELAY_LISTEN", "127.0.0.1:8787"), "address to listen on; loopback when a reverse proxy is in front ($PIRU_RELAY_LISTEN)")
	fs.StringVar(&c.dataDir, "data", envString("PIRU_RELAY_DATA", ""), "data directory, required ($PIRU_RELAY_DATA)")
	fs.StringVar(&c.clientIPHeader, "client-ip-header", envString("PIRU_RELAY_CLIENT_IP_HEADER", ""), "header in which the reverse proxy in front passes the caller's address, such as X-Forwarded-For; needs a loopback -listen ($PIRU_RELAY_CLIENT_IP_HEADER)")
	var hosts string
	fs.StringVar(&hosts, "host", envString("PIRU_RELAY_HOST", ""), "the name clients reach this relay by, such as relay.example.org (add :port unless it is 443; several names are separated by commas); requests must be signed for one of them ($PIRU_RELAY_HOST)")
	authV1, err := envBool("PIRU_RELAY_AUTH_V1", false)
	if err != nil {
		return c, err
	}
	var origins string
	fs.StringVar(&origins, "web-origin", envString("PIRU_RELAY_WEB_ORIGIN", ""), "a site whose pages may use this relay from a browser, such as https://app.example.org (several are separated by commas; * allows every site); none by default ($PIRU_RELAY_WEB_ORIGIN)")
	fs.BoolVar(&c.authV1, "auth-v1", authV1, "also accept requests signed without a host, from Piru 1.18 and older; such a signature is valid on every relay that accepts them ($PIRU_RELAY_AUTH_V1)")
	// A value in the environment that does not parse is an error, as it is on the command
	// line: a default taken in its place would leave the operator's limit unset without a word.
	defaults := relay.DefaultLimits()
	if c.storeBudget, err = envByteSize("PIRU_RELAY_STORE_BUDGET", defaults.StoreBudget); err != nil {
		return c, err
	}
	if c.minFree, err = envByteSize("PIRU_RELAY_MIN_FREE", defaults.MinFreeBytes); err != nil {
		return c, err
	}
	statsInterval, err := envDuration("PIRU_RELAY_STATS_INTERVAL", 15*time.Minute)
	if err != nil {
		return c, err
	}
	fs.Var(&c.storeBudget, "store-budget", "largest the database may grow before sends are refused, such as 6GiB ($PIRU_RELAY_STORE_BUDGET)")
	fs.Var(&c.minFree, "min-free", "free space a send must leave on the data directory's file system, such as 4GiB ($PIRU_RELAY_MIN_FREE)")
	fs.DurationVar(&c.statsInterval, "stats-interval", statsInterval, "how often to log aggregate counts ($PIRU_RELAY_STATS_INTERVAL)")
	fs.StringVar(&c.apns.KeyPath, "apns-key", envString("PIRU_RELAY_APNS_KEY", ""), "APNs .p8 key path ($PIRU_RELAY_APNS_KEY)")
	fs.StringVar(&c.apns.KeyID, "apns-key-id", envString("PIRU_RELAY_APNS_KEY_ID", ""), "APNs key id ($PIRU_RELAY_APNS_KEY_ID)")
	fs.StringVar(&c.apns.TeamID, "apns-team-id", envString("PIRU_RELAY_APNS_TEAM_ID", ""), "Apple team id ($PIRU_RELAY_APNS_TEAM_ID)")
	fs.StringVar(&c.apns.Topic, "apns-topic", envString("PIRU_RELAY_APNS_TOPIC", ""), "APNs topic, the app's bundle id ($PIRU_RELAY_APNS_TOPIC)")
	fs.StringVar(&c.fcmAccount, "fcm-service-account", envString("PIRU_RELAY_FCM_SERVICE_ACCOUNT", ""), "FCM service-account JSON path ($PIRU_RELAY_FCM_SERVICE_ACCOUNT)")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if c.dataDir == "" {
		return c, errors.New("-data is required")
	}
	if c.statsInterval <= 0 {
		return c, errors.New("-stats-interval must be above zero")
	}
	for _, name := range strings.Split(hosts, ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		canonical, ok := wire.CanonicalHost(name)
		if !ok {
			return c, fmt.Errorf("-host %q is not a host name with an optional :port", name)
		}
		c.hosts = append(c.hosts, canonical)
	}
	// Without a name no v2 request is accepted, and v2 is all a current client sends.
	if len(c.hosts) == 0 {
		return c, errors.New("-host is required: the name clients reach this relay by, such as relay.example.org ($PIRU_RELAY_HOST)")
	}
	for _, origin := range strings.Split(origins, ",") {
		if origin = strings.TrimSpace(origin); origin == "" {
			continue
		}
		canonical, ok := relay.CanonicalOrigin(origin)
		if !ok {
			return c, fmt.Errorf("-web-origin %q is not an origin: https://name with an optional :port and nothing after it, or *", origin)
		}
		c.webOrigins = append(c.webOrigins, canonical)
	}
	host, _, err := net.SplitHostPort(c.listen)
	if err != nil {
		return c, fmt.Errorf("-listen: %w", err)
	}
	// The rate limiter trusts the client-address header, which only the reverse proxy may set:
	// a listener anyone else can reach would let them choose their own rate-limit key.
	if ip := net.ParseIP(host); c.clientIPHeader != "" && (ip == nil || !ip.IsLoopback()) {
		return c, errors.New("-client-ip-header needs a loopback -listen address")
	}
	return c, nil
}

// tokenStore adapts the store to the push dispatcher.
type tokenStore struct{ s *store.Store }

func (t tokenStore) PushTarget(mb string) (push.Target, bool, error) {
	p, ok, err := t.s.Push(mb)
	return push.Target{Platform: p.Platform, Token: p.Token, Sandbox: p.Sandbox}, ok, err
}

func (t tokenStore) PushTargets(mbs []string) (map[string]push.Target, error) {
	ps, err := t.s.Pushes(mbs)
	out := make(map[string]push.Target, len(ps))
	for mb, p := range ps {
		out[mb] = push.Target{Platform: p.Platform, Token: p.Token, Sandbox: p.Sandbox}
	}
	return out, err
}

func (t tokenStore) ClearPushToken(mb, token string) error { return t.s.ClearPushToken(mb, token) }

func notifiers(c config) (map[string]push.Notifier, error) {
	n := map[string]push.Notifier{}
	a := c.apns
	switch {
	case a.KeyPath == "" && a.KeyID == "" && a.TeamID == "" && a.Topic == "":
	case a.KeyPath != "" && a.KeyID != "" && a.TeamID != "" && a.Topic != "":
		apns, err := push.NewAPNs(a)
		if err != nil {
			return nil, err
		}
		n[push.PlatformAPNs] = apns
	default:
		return nil, errors.New("APNs needs all of -apns-key, -apns-key-id, -apns-team-id and -apns-topic")
	}
	if c.fcmAccount != "" {
		fcm, err := push.NewFCM(c.fcmAccount)
		if err != nil {
			return nil, err
		}
		n[push.PlatformFCM] = fcm
	}
	return n, nil
}

// versionLine is what piru-relay -version prints: the release, the protocol version and the
// signature versions the binary can check.
func versionLine() string {
	auth := make([]string, len(wire.AuthVersions))
	for i, v := range wire.AuthVersions {
		auth[i] = strconv.Itoa(v)
	}
	return fmt.Sprintf("piru-relay %s (protocol %d, auth %s)", relay.Release, wire.ProtocolVersion, strings.Join(auth, " "))
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("exiting", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	if len(os.Args) == 2 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(versionLine())
		return nil
	}
	cfg, err := parseConfig(os.Args[1:])
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	ns, err := notifiers(cfg)
	if err != nil {
		return err
	}
	dispatcher := push.NewDispatcher(tokenStore{st}, ns, 10*time.Second, log)
	defer dispatcher.Close()

	limits := relay.DefaultLimits()
	limits.StoreBudget = int64(cfg.storeBudget)
	limits.MinFreeBytes = int64(cfg.minFree)
	free := freeBytes(cfg.dataDir)
	switch {
	case free == nil:
		log.Warn("free disk space cannot be read on this system; only -store-budget bounds the database")
	default:
		if n, err := free(); err == nil && n < limits.MinFreeBytes {
			log.Warn("the data directory has less free space than -min-free; sends are refused until it has more",
				"free", byteSize(n).String(), "min_free", cfg.minFree.String())
		}
	}

	srv := relay.New(relay.Options{
		Store:          st,
		Limits:         limits,
		ClientIPHeader: cfg.clientIPHeader,
		Hosts:          cfg.hosts,
		AuthV1:         cfg.authV1,
		WebOrigins:     cfg.webOrigins,
		Pusher:         dispatcher,
		Logger:         log,
		FreeBytes:      free,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Long-polls end with this context, so a shutdown does not wait out their 25 s.
	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()

	httpServer := &http.Server{
		Addr:              cfg.listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second, // a 25 s long-poll, then up to 4 MiB of blobs to a slow phone
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
		ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}

	go srv.RunJanitor(ctx, time.Minute)
	go func() {
		t := time.NewTicker(cfg.statsInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				srv.LogStats()
				sent, failed, rejected := dispatcher.Counts()
				log.Info("push stats", "sent", sent, "failed", failed, "rejected_tokens", rejected)
			}
		}
	}()

	if cfg.authV1 {
		log.Warn("-auth-v1 is on: requests signed without a host are accepted, and such a signature is valid on every relay that accepts them")
	}
	if slices.Contains(cfg.webOrigins, relay.AnyOrigin) {
		log.Warn("-web-origin * is on: the pages of every site can use this relay, and a page sends from each of its visitors' addresses, which the per-address limits do not bound")
	}
	log.Info("piru-relay starting", "listen", cfg.listen, "hosts", strings.Join(cfg.hosts, ","), "auth_v1", cfg.authV1,
		"web_origins", strings.Join(cfg.webOrigins, ","),
		"client_ip_header", cfg.clientIPHeader,
		"store_budget", cfg.storeBudget.String(), "min_free", cfg.minFree.String(),
		"apns", ns[push.PlatformAPNs] != nil, "fcm", ns[push.PlatformFCM] != nil)
	errc := make(chan error, 1)
	go func() { errc <- httpServer.Serve(ln) }()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("piru-relay shutting down")
	cancelBase()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return err
	}
	srv.LogStats()
	return nil
}
