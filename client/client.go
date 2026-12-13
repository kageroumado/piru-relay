// Package client is a Go client for the Piru relay protocol v1, signing with auth v2. It is what the relay's
// end-to-end tests drive, and the reference for the app's Swift and Kotlin transports: Sign
// shows every step of request authentication in order.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/kageroumado/piru-relay/wire"
)

// Client talks to one relay as one device.
type Client struct {
	BaseURL string // e.g. https://relay.example.org, no trailing slash
	// Host is the relay's name as requests are signed for it. Empty means BaseURL's host and
	// port in their canonical spelling (wire.CanonicalHost).
	Host string
	// V1 signs without a host, as clients before auth v2 did.
	V1   bool
	Key  ed25519.PrivateKey
	HTTP *http.Client
	Now  func() time.Time // defaults to time.Now
}

// New returns a Client for key at baseURL.
func New(baseURL string, key ed25519.PrivateKey) *Client {
	return &Client{BaseURL: baseURL, Key: key, HTTP: http.DefaultClient, Now: time.Now}
}

// Mailbox is this device's mailbox id.
func (c *Client) Mailbox() string {
	return wire.MailboxID(c.Key.Public().(ed25519.PublicKey))
}

// SignedHost is the relay's name as this client signs for it: Host, or the host of BaseURL.
// It comes from the address this client dials and from nowhere else. What a relay says about
// itself (GET /v1/health) is written by the relay, and signing for a name taken from there
// would hand a hostile relay signatures made out to another one.
func (c *Client) SignedHost() (string, error) {
	if c.Host != "" {
		return c.Host, nil
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return "", fmt.Errorf("relay: base URL: %w", err)
	}
	name := u.Host
	if u.Scheme == "http" && u.Port() == "" {
		name += ":80"
	}
	host, ok := wire.CanonicalHost(name)
	if !ok || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("relay: base URL %q has no host name to sign for", c.BaseURL)
	}
	return host, nil
}

// Sign adds the five authentication headers to req, whose body is body (nil for none):
//
//  1. Piru-Key: base64url-nopad of the 32-byte Ed25519 public key.
//  2. Piru-Time: the current unix time in seconds, plain decimal.
//  3. Piru-Nonce: base64url-nopad of 16 fresh random bytes.
//  4. Piru-Host: the relay's host[:port], lower case, without a port of 443.
//  5. Piru-Signature: base64url-nopad of the Ed25519 signature over wire.SigningStringV2 of the
//     method, the request target (path plus "?query" when there is one, exactly as sent), the
//     time, nonce and host header values, and the body.
//
// With V1 set, Piru-Host is left out and the signature is over wire.SigningString.
func (c *Client) Sign(req *http.Request, body []byte) error {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	nonce := make([]byte, wire.NonceLen)
	_, _ = rand.Read(nonce)
	ts := strconv.FormatInt(now().Unix(), 10)
	n := wire.Encode(nonce)
	msg := wire.SigningString(req.Method, req.URL.RequestURI(), ts, n, body)
	if !c.V1 {
		host, err := c.SignedHost()
		if err != nil {
			return err
		}
		msg = wire.SigningStringV2(req.Method, req.URL.RequestURI(), ts, n, host, body)
		req.Header.Set(wire.HeaderHost, host)
	}
	req.Header.Set(wire.HeaderKey, wire.Encode(c.Key.Public().(ed25519.PublicKey)))
	req.Header.Set(wire.HeaderTime, ts)
	req.Header.Set(wire.HeaderNonce, n)
	req.Header.Set(wire.HeaderSignature, wire.Encode(ed25519.Sign(c.Key, msg)))
	return nil
}

// StatusError is a non-2xx answer.
type StatusError struct {
	Code int
	Body string
}

func (e *StatusError) Error() string { return fmt.Sprintf("relay: status %d: %s", e.Code, e.Body) }

// Do sends a signed request for method and target (path plus optional query) and decodes a JSON
// answer into out when out is non-nil.
func (c *Client) Do(ctx context.Context, method, target string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := c.Sign(req, body); err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return &StatusError{Code: resp.StatusCode, Body: string(raw)}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// Send stores blob (already padded to a bucket size) for each recipient mailbox. Each recipient
// sees the item under an id of its own mailbox.
func (c *Client) Send(ctx context.Context, to []string, blob []byte) error {
	_, err := c.SendFull(ctx, to, blob)
	return err
}

// SendFull is Send that also returns the recipients the relay had no room for: their mailbox
// (or this sender's share of it) is at its caps, and they did not get the item. The rest did.
// When none had room the relay answers 507 and nothing is stored.
func (c *Client) SendFull(ctx context.Context, to []string, blob []byte) ([]string, error) {
	var answer struct {
		Full []string `json:"full"`
	}
	err := c.Do(ctx, http.MethodPost, "/v1/send", map[string]any{"to": to, "blob": wire.Encode(blob)}, &answer)
	return answer.Full, err
}

// Item is one waiting blob.
type Item struct {
	ID   string
	From string
	Blob []byte
}

// Inbox returns waiting items, long-polling up to wait seconds when there are none.
func (c *Client) Inbox(ctx context.Context, wait int) ([]Item, error) {
	return c.InboxAfter(ctx, "", wait)
}

// InboxAfter returns waiting items whose id sorts after after ("" for all), long-polling up to
// wait seconds when there are none. after may name an item already acknowledged.
func (c *Client) InboxAfter(ctx context.Context, after string, wait int) ([]Item, error) {
	q := url.Values{}
	if wait > 0 {
		q.Set("wait", strconv.Itoa(wait))
	}
	if after != "" {
		q.Set("after", after)
	}
	target := "/v1/inbox"
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	var out struct {
		Items []struct {
			ID   string `json:"id"`
			Blob string `json:"blob"`
			From string `json:"from"`
		} `json:"items"`
	}
	if err := c.Do(ctx, http.MethodGet, target, nil, &out); err != nil {
		return nil, err
	}
	items := make([]Item, len(out.Items))
	for i, it := range out.Items {
		b, err := wire.Decode(it.Blob)
		if err != nil {
			return nil, err
		}
		items[i] = Item{ID: it.ID, From: it.From, Blob: b}
	}
	return items, nil
}

// Ack deletes the given items from this mailbox.
func (c *Client) Ack(ctx context.Context, ids ...string) error {
	return c.Do(ctx, http.MethodPost, "/v1/ack", map[string]any{"ids": ids}, nil)
}

// SetPush registers this device's push token.
func (c *Client) SetPush(ctx context.Context, platform, token string, sandbox bool) error {
	return c.Do(ctx, http.MethodPut, "/v1/push", map[string]any{"platform": platform, "token": token, "sandbox": sandbox}, nil)
}

// ClearPush forgets this device's push token.
func (c *Client) ClearPush(ctx context.Context) error {
	return c.Do(ctx, http.MethodDelete, "/v1/push", nil, nil)
}

// DeleteMailbox deletes this device's mailbox, its items and its push token.
func (c *Client) DeleteMailbox(ctx context.Context) error {
	return c.Do(ctx, http.MethodDelete, "/v1/mailbox", nil, nil)
}

// JoinMsg is one message in a join slot.
type JoinMsg struct {
	N    int
	From string
	Msg  []byte
}

// JoinPost appends msg to slot.
func (c *Client) JoinPost(ctx context.Context, slot string, msg []byte) error {
	return c.Do(ctx, http.MethodPost, "/v1/join/"+url.PathEscape(slot), map[string]any{"msg": wire.Encode(msg)}, nil)
}

// JoinRead returns slot's messages numbered above after, long-polling up to wait seconds.
func (c *Client) JoinRead(ctx context.Context, slot string, after, wait int) ([]JoinMsg, error) {
	target := "/v1/join/" + url.PathEscape(slot) + "?after=" + strconv.Itoa(after)
	if wait > 0 {
		target += "&wait=" + strconv.Itoa(wait)
	}
	var out struct {
		Msgs []struct {
			N    int    `json:"n"`
			From string `json:"from"`
			Msg  string `json:"msg"`
		} `json:"msgs"`
	}
	if err := c.Do(ctx, http.MethodGet, target, nil, &out); err != nil {
		return nil, err
	}
	msgs := make([]JoinMsg, len(out.Msgs))
	for i, m := range out.Msgs {
		b, err := wire.Decode(m.Msg)
		if err != nil {
			return nil, err
		}
		msgs[i] = JoinMsg{N: m.N, From: m.From, Msg: b}
	}
	return msgs, nil
}

// JoinSpend spends slot.
func (c *Client) JoinSpend(ctx context.Context, slot string) error {
	return c.Do(ctx, http.MethodDelete, "/v1/join/"+url.PathEscape(slot), nil, nil)
}
