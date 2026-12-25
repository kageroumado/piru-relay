package relay

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/kageroumado/piru-relay/wire"
)

// A browser lets a page send signed requests to the relay, and read the answers, only when the
// relay's answers name the page's origin (CORS). A relay names the origins it was started with
// and no others: its flood limits count by address, and a page open in many browsers sends from
// every visitor's address.

// AnyOrigin, as a web origin, allows the pages of every site.
const AnyOrigin = "*"

const (
	corsMethods = "GET, POST, PUT, DELETE"
	corsHeaders = wire.HeaderKey + ", " + wire.HeaderTime + ", " + wire.HeaderNonce + ", " + wire.HeaderHost + ", " +
		wire.HeaderSignature + ", Content-Type"
	// corsExposed are the answer headers a page may read besides the ones a browser always shows.
	corsExposed = wire.HeaderServerTime + ", Retry-After"
	// corsMaxAge is how long a browser may reuse a preflight's answer, in seconds. Browsers cap
	// it lower themselves (Chrome at two hours).
	corsMaxAge = "86400"
)

// CanonicalOrigin returns text as a browser writes an origin in its Origin header:
// scheme://host[:port] in lower case, without the scheme's default port. It reports false for
// anything else, a URL with a path included, and for a spelling it cannot bring to the
// browser's: an origin is matched as text, so one spelled another way would match nothing.
// AnyOrigin is returned as it is.
func CanonicalOrigin(text string) (string, bool) {
	if text == AnyOrigin {
		return AnyOrigin, true
	}
	u, err := url.Parse(text)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.HasSuffix(text, "#") {
		return "", false
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if host == "" || strings.HasSuffix(u.Host, ":") || strings.HasSuffix(host, ".") {
		return "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		// A browser writes an address in its shortest form, and an IPv4 address inside an IPv6
		// one in hexadecimal, which netip does not.
		if addr.Zone() != "" || addr.Is4In6() {
			return "", false
		}
		host = addr.String()
	} else if !isHostName(host) {
		return "", false
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
		port = strconv.Itoa(n)
	}
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return u.Scheme + "://" + host, true
}

// isHostName reports whether host, in lower case, is a name a browser sends as written: ASCII
// letters, digits, hyphens and underscores in labels, an international name in its ASCII form.
// A name whose last label is a number is refused, since a browser reads such a host as an
// IPv4 address and rewrites it.
func isHostName(host string) bool {
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	if _, err := strconv.ParseUint(strings.TrimPrefix(last, "0x"), 16, 64); err == nil && (last[0] >= '0' && last[0] <= '9') {
		return false
	}
	return true
}

// webOrigins is the set of origins a relay allows.
type webOrigins struct {
	any   bool
	named map[string]bool
}

func newWebOrigins(origins []string) webOrigins {
	o := webOrigins{named: make(map[string]bool, len(origins))}
	for _, origin := range origins {
		if origin == AnyOrigin {
			o.any = true
		} else {
			o.named[origin] = true
		}
	}
	return o
}

// allow sets the headers that let the page that sent r read the answer, and reports whether its
// origin is an allowed one. A relay that allows no origin sets nothing.
func (o webOrigins) allow(w http.ResponseWriter, r *http.Request) bool {
	if !o.any && len(o.named) == 0 {
		return false
	}
	h := w.Header()
	origin := r.Header.Get("Origin")
	switch {
	case origin == "":
		return false
	case o.any:
		h.Set("Access-Control-Allow-Origin", AnyOrigin)
	case o.named[origin]:
		h.Set("Access-Control-Allow-Origin", origin)
		// The answer names the origin it was made for, which a cache in between has to know.
		h.Add("Vary", "Origin")
	default:
		return false
	}
	h.Set("Access-Control-Expose-Headers", corsExposed)
	return true
}

// isPreflight reports whether r is the question a browser asks before a page's request that
// carries the signature headers: OPTIONS, naming the method to come.
func isPreflight(r *http.Request) bool {
	return r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""
}

// answerPreflight tells the browser which methods and headers a page may send.
func answerPreflight(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Access-Control-Allow-Methods", corsMethods)
	h.Set("Access-Control-Allow-Headers", corsHeaders)
	h.Set("Access-Control-Max-Age", corsMaxAge)
	w.WriteHeader(http.StatusNoContent)
}
