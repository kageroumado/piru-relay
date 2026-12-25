package main

import (
	"os"
	"testing"

	"github.com/kageroumado/piru-relay/internal/relay"
)

func TestByteSize(t *testing.T) {
	for in, want := range map[string]int64{
		"0": 0, "4096": 4096, "512KiB": 512 << 10, "256MiB": 256 << 20, "6GiB": 6 << 30, "6 GiB": 6 << 30,
	} {
		got, err := parseByteSize(in)
		if err != nil || int64(got) != want {
			t.Errorf("parseByteSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "GiB", "-1", "1.5GiB", "6GB", "6gib", "9223372036854775807GiB"} {
		if got, err := parseByteSize(in); err == nil {
			t.Errorf("parseByteSize(%q) = %d, want an error", in, got)
		}
	}
	for in, want := range map[byteSize]string{6 << 30: "6GiB", 1536 << 20: "1536MiB", 4096: "4KiB", 1000: "1000", 0: "0"} {
		if got := in.String(); got != want {
			t.Errorf("byteSize(%d).String() = %q, want %q", int64(in), got, want)
		}
	}
}

func TestParseConfig(t *testing.T) {
	// The environment of whoever runs the tests stays out of them.
	for _, name := range []string{"DATA", "LISTEN", "CLIENT_IP_HEADER", "STORE_BUDGET", "MIN_FREE", "STATS_INTERVAL",
		"APNS_KEY", "APNS_KEY_ID", "APNS_TEAM_ID", "APNS_TOPIC", "FCM_SERVICE_ACCOUNT", "HOST", "AUTH_V1", "WEB_ORIGIN"} {
		t.Setenv("PIRU_RELAY_"+name, "")
		os.Unsetenv("PIRU_RELAY_" + name)
	}

	// A relay is started with its name.
	if _, err := parseConfig([]string{"-data", "/tmp/x"}); err == nil {
		t.Error("a relay without -host was accepted")
	}
	if _, err := parseConfig([]string{"-data", "/tmp/x", "-auth-v1"}); err == nil {
		t.Error("a relay with -auth-v1 and no -host was accepted")
	}
	named, err := parseConfig([]string{"-data", "/tmp/x", "-host", "Relay.Example.org:443, relay.example.org:8443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(named.hosts) != 2 || named.hosts[0] != "relay.example.org" || named.hosts[1] != "relay.example.org:8443" || named.authV1 {
		t.Errorf("hosts %q, auth v1 %v", named.hosts, named.authV1)
	}
	if _, err := parseConfig([]string{"-data", "/tmp/x", "-host", "https://relay.example.org"}); err == nil {
		t.Error("a URL was accepted as -host")
	}
	if both, err := parseConfig([]string{"-data", "/tmp/x", "-host", "relay.example.org", "-auth-v1"}); err != nil || !both.authV1 {
		t.Errorf("-host with -auth-v1: %+v, %v", both, err)
	}
	// No page may use a relay until it is told which sites' pages.
	if len(named.webOrigins) != 0 {
		t.Errorf("web origins %q without the flag", named.webOrigins)
	}
	web, err := parseConfig([]string{"-data", "/tmp/x", "-host", "relay.example.org",
		"-web-origin", "https://App.Example.org:443, http://localhost:5173"})
	if err != nil {
		t.Fatal(err)
	}
	if len(web.webOrigins) != 2 || web.webOrigins[0] != "https://app.example.org" || web.webOrigins[1] != "http://localhost:5173" {
		t.Errorf("web origins %q", web.webOrigins)
	}
	for _, bad := range []string{"app.example.org", "https://app.example.org/", "https://app.example.org/app", "https://*.example.org/x", "ftp://app.example.org"} {
		if _, err := parseConfig([]string{"-data", "/tmp/x", "-host", "relay.example.org", "-web-origin", bad}); err == nil {
			t.Errorf("-web-origin %q was accepted", bad)
		}
	}
	every, err := parseConfig([]string{"-data", "/tmp/x", "-host", "relay.example.org", "-web-origin", "*"})
	if err != nil || len(every.webOrigins) != 1 || every.webOrigins[0] != relay.AnyOrigin {
		t.Errorf("-web-origin *: %q, %v", every.webOrigins, err)
	}
	// The unit file names the sites in the environment.
	t.Setenv("PIRU_RELAY_WEB_ORIGIN", "https://app.example.org")
	fromEnv, err := parseConfig([]string{"-data", "/tmp/x", "-host", "relay.example.org"})
	if err != nil || len(fromEnv.webOrigins) != 1 || fromEnv.webOrigins[0] != "https://app.example.org" {
		t.Errorf("PIRU_RELAY_WEB_ORIGIN: %q, %v", fromEnv.webOrigins, err)
	}
	os.Unsetenv("PIRU_RELAY_WEB_ORIGIN")
	t.Setenv("PIRU_RELAY_AUTH_V1", "yes")
	if _, err := parseConfig([]string{"-data", "/tmp/x", "-host", "relay.example.org"}); err == nil {
		t.Error("PIRU_RELAY_AUTH_V1=yes was accepted")
	}
	os.Unsetenv("PIRU_RELAY_AUTH_V1")
	t.Setenv("PIRU_RELAY_HOST", "relay.example.org")
	t.Setenv("PIRU_RELAY_STORE_BUDGET", "2GiB")
	c, err := parseConfig([]string{"-data", "/tmp/x", "-min-free", "512MiB"})
	if err != nil {
		t.Fatal(err)
	}
	if c.storeBudget != 2<<30 || c.minFree != 512<<20 {
		t.Errorf("store budget %d, min free %d", c.storeBudget, c.minFree)
	}
	if c.clientIPHeader != "" {
		t.Errorf("client-address header %q without the flag", c.clientIPHeader)
	}

	// The header is trusted, so only a listener the reverse proxy alone can reach may use it.
	if _, err := parseConfig([]string{"-data", "/tmp/x", "-listen", "0.0.0.0:8787", "-client-ip-header", "X-Forwarded-For"}); err == nil {
		t.Error("a public listener accepted -client-ip-header")
	}
	if _, err := parseConfig([]string{"-data", "/tmp/x", "-listen", "[::1]:8787", "-client-ip-header", "X-Forwarded-For"}); err != nil {
		t.Errorf("a loopback listener refused -client-ip-header: %v", err)
	}
	if _, err := parseConfig([]string{"-listen", "127.0.0.1:8787"}); err == nil {
		t.Error("no -data was accepted")
	}
	if _, err := parseConfig([]string{"-data", "/tmp/x", "-stats-interval", "0"}); err == nil {
		t.Error("a zero -stats-interval was accepted")
	}

	// A size or duration in the environment that does not parse stops the start.
	t.Setenv("PIRU_RELAY_MIN_FREE", "500MB")
	if _, err := parseConfig([]string{"-data", "/tmp/x"}); err == nil {
		t.Error("PIRU_RELAY_MIN_FREE=500MB was accepted")
	}
	t.Setenv("PIRU_RELAY_MIN_FREE", "500MiB")
	t.Setenv("PIRU_RELAY_STATS_INTERVAL", "fifteen")
	if _, err := parseConfig([]string{"-data", "/tmp/x"}); err == nil {
		t.Error("PIRU_RELAY_STATS_INTERVAL=fifteen was accepted")
	}
}

func TestVersionLine(t *testing.T) {
	if got, want := versionLine(), "piru-relay "+relay.Release+" (protocol 1, auth 1 2)"; got != want {
		t.Errorf("versionLine() = %q, want %q", got, want)
	}
}
