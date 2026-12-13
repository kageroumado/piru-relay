// Package wire holds the parts of the Piru relay protocol v1 that the relay and every client
// must compute byte for byte: the request signing string, mailbox ids, and strict base64url.
//
// It is the reference for the Swift and Kotlin clients. The contract it implements is the
// Interface section of README.md.
package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// AuthContext is the context string that prefixes every relay request signature. A device key
// signs nothing bare: each use of the key has its own context, so a relay request signature can
// never be replayed as a sync batch or a join statement.
const AuthContext = "glass.kagerou.piru.relay.auth.v1"

// AuthContextV2 is the first line of the signing string of a request that names its relay.
const AuthContextV2 = "glass.kagerou.piru.relay.auth.v2"

// Request headers carried by every authenticated request.
const (
	HeaderKey       = "Piru-Key"
	HeaderTime      = "Piru-Time"
	HeaderNonce     = "Piru-Nonce"
	HeaderSignature = "Piru-Signature"
)

// HeaderHost names the relay a request was signed for, as host[:port] in the form CanonicalHost
// returns. A request that carries it is signed over SigningStringV2.
const HeaderHost = "Piru-Host"

// HeaderServerTime carries the relay's clock, in unix seconds, on a 401 whose error is "clock":
// Piru-Time was too far behind or ahead of it.
const HeaderServerTime = "Piru-Server-Time"

// Byte lengths fixed by the contract.
const (
	PublicKeyLen = ed25519.PublicKeySize // 32
	SignatureLen = ed25519.SignatureSize // 64
	NonceLen     = 16
	MailboxIDLen = 43 // base64url-nopad of a 32-byte SHA-256
	SlotIDLen    = 43
)

// SigningString returns the exact bytes a device signs for one relay request:
//
//	glass.kagerou.piru.relay.auth.v1 \n
//	METHOD \n
//	target \n
//	timestamp \n
//	nonce \n
//	hex(SHA-256(body))
//
// Each line is joined by a single LF (0x0A) and the last line has no trailing newline.
//
//   - method is the HTTP method in upper case, as sent ("GET", "POST", "PUT", "DELETE").
//   - target is the request target exactly as it appears on the request line: the path, plus
//     "?" and the query when the request has one ("/v1/inbox?wait=25", "/v1/send"). It is never
//     an absolute URL, and a request without a query has no trailing "?".
//   - timestamp is the Piru-Time header value exactly as sent (decimal unix seconds).
//   - nonce is the Piru-Nonce header value exactly as sent (base64url-nopad of 16 bytes).
//   - body is the raw request body; an empty body hashes as SHA-256 of zero bytes
//     (e3b0c442…b855). The hex digest is lower case.
func SigningString(method, target, timestamp, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	var b bytes.Buffer
	b.Grow(len(AuthContext) + len(method) + len(target) + len(timestamp) + len(nonce) + 2*sha256.Size + 5)
	b.WriteString(AuthContext)
	b.WriteByte('\n')
	b.WriteString(method)
	b.WriteByte('\n')
	b.WriteString(target)
	b.WriteByte('\n')
	b.WriteString(timestamp)
	b.WriteByte('\n')
	b.WriteString(nonce)
	b.WriteByte('\n')
	b.WriteString(hex.EncodeToString(sum[:]))
	return b.Bytes()
}

// SigningStringV2 returns the bytes a device signs for a request to one named relay:
//
//	glass.kagerou.piru.relay.auth.v2 \n
//	METHOD \n
//	target \n
//	timestamp \n
//	nonce \n
//	host \n
//	hex(SHA-256(body))
//
// host is the Piru-Host header value exactly as sent; every other line is as in SigningString.
// A relay verifies it only for a host it was started with, so the signature is worth nothing
// to any other relay, where the same key has the same mailbox id.
func SigningStringV2(method, target, timestamp, nonce, host string, body []byte) []byte {
	sum := sha256.Sum256(body)
	var b bytes.Buffer
	b.Grow(len(AuthContextV2) + len(method) + len(target) + len(timestamp) + len(nonce) + len(host) + 2*sha256.Size + 6)
	for _, line := range []string{AuthContextV2, method, target, timestamp, nonce, host} {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString(hex.EncodeToString(sum[:]))
	return b.Bytes()
}

// HostMaxLen is the longest host name CanonicalHost accepts, without its port.
const HostMaxLen = 253

// CanonicalHost returns the one spelling of a relay's host[:port] that is signed and compared:
// lower case, no trailing dot, and no port when it is 443. It accepts a DNS name or an IPv4
// address (labels of ASCII letters, digits and hyphens that neither start nor end with a
// hyphen) with an optional decimal port, and nothing else: no scheme, path, user, space,
// bracketed address or character outside ASCII. Only A to Z change case, byte by byte, so every
// language's port of this function agrees whatever its locale.
//
// The name is that of an https relay. A client that reaches one over plain http, as a local
// test does, names the port even when it is 80.
func CanonicalHost(s string) (string, bool) {
	host, port := s, ""
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		host, port = s[:i], s[i+1:]
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", false
		}
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > HostMaxLen {
		return "", false
	}
	lower := []byte(host)
	for i, c := range lower {
		if c >= 'A' && c <= 'Z' {
			lower[i] = c + ('a' - 'A')
		}
	}
	host = string(lower)
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	if port == "" || port == "443" {
		return host, true
	}
	return host + ":" + port, true
}

// MailboxID returns base64url-nopad(SHA-256(public key)), the 43-character mailbox id that a
// request signed by this key authenticates.
func MailboxID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return Encode(sum[:])
}

// Encode is base64url without padding, the encoding of every byte field on the wire.
func Encode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// ErrEncoding reports a field that is not canonical base64url-nopad.
var ErrEncoding = errors.New("wire: not canonical base64url")

// Decode decodes canonical base64url without padding. It refuses padding, whitespace and line
// breaks (which Go's decoder would otherwise skip), the standard alphabet's '+' and '/', and
// non-zero trailing bits, so every value has exactly one accepted spelling.
func Decode(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		if !ok {
			return nil, ErrEncoding
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, ErrEncoding
	}
	return b, nil
}

// DecodeLen decodes canonical base64url and requires exactly n bytes.
func DecodeLen(s string, n int) ([]byte, error) {
	if len(s) != base64.RawURLEncoding.EncodedLen(n) {
		return nil, ErrEncoding
	}
	b, err := Decode(s)
	if err != nil || len(b) != n {
		return nil, ErrEncoding
	}
	return b, nil
}

// ValidMailboxID reports whether s is a well-formed mailbox id (or join slot id): 43 canonical
// base64url characters encoding 32 bytes.
func ValidMailboxID(s string) bool {
	_, err := DecodeLen(s, sha256.Size)
	return err == nil
}

// ItemIDLen is the length of an inbox item id: max(the mailbox's last id + 1, the arrival time
// in unix microseconds), in decimal, zero-padded to 16 digits. Ids are fixed width and rise
// strictly within a mailbox, so comparing two ids bytewise orders them by arrival;
// GET /v1/inbox?after=<id> relies on that.
const ItemIDLen = 16

// ValidItemID reports whether s is a well-formed item id: exactly ItemIDLen ASCII digits.
func ValidItemID(s string) bool {
	if len(s) != ItemIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// BlobBuckets are the only blob lengths the relay stores, in bytes: 1, 4, 16, 64, 256 and
// 1024 KiB. Clients pad every sealed envelope with zeros up to the smallest bucket it fits.
var BlobBuckets = [...]int{1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20}

// MaxBlob is the largest blob the relay accepts (1 MiB).
const MaxBlob = 1 << 20

// IsBucket reports whether n is one of BlobBuckets.
func IsBucket(n int) bool {
	for _, b := range BlobBuckets {
		if n == b {
			return true
		}
	}
	return false
}
