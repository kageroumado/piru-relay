package push

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"sync"
	"time"
)

// APNs endpoints (HTTP/2 only).
const (
	apnsProduction = "https://api.push.apple.com"
	apnsSandbox    = "https://api.sandbox.push.apple.com"
)

// apnsTokenLifetime is how long one provider token is reused. Apple refuses tokens older than an
// hour and throttles providers that mint a new one more often than every 20 minutes.
const apnsTokenLifetime = 50 * time.Minute

// APNsPayload is the whole body of every APNs push: a background wake with no alert, sound,
// badge or data.
func APNsPayload() []byte { return []byte(`{"aps":{"content-available":1}}`) }

// APNsConfig is the token-based (.p8) provider configuration.
type APNsConfig struct {
	KeyPath string // AuthKey_XXXXXXXXXX.p8
	KeyID   string
	TeamID  string
	Topic   string // the app's bundle id
}

// APNs sends background pushes through Apple's provider API with token-based auth.
type APNs struct {
	keyID, teamID, topic string
	key                  *ecdsa.PrivateKey
	client               *http.Client
	production, sandbox  string
	now                  func() time.Time

	mu      sync.Mutex
	jwt     string
	jwtMade time.Time
}

// NewAPNs loads the .p8 key named in cfg.
func NewAPNs(cfg APNsConfig) (*APNs, error) {
	if cfg.KeyPath == "" || cfg.KeyID == "" || cfg.TeamID == "" || cfg.Topic == "" {
		return nil, errors.New("push: APNs needs key path, key id, team id and topic")
	}
	pemBytes, err := os.ReadFile(cfg.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("push: reading APNs key: %w", err)
	}
	key, err := ParseAPNsKey(pemBytes)
	if err != nil {
		return nil, err
	}
	return newAPNs(key, cfg, &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2:   true,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     5 * time.Minute,
		},
	}), nil
}

func newAPNs(key *ecdsa.PrivateKey, cfg APNsConfig, client *http.Client) *APNs {
	return &APNs{
		keyID: cfg.KeyID, teamID: cfg.TeamID, topic: cfg.Topic,
		key: key, client: client,
		production: apnsProduction, sandbox: apnsSandbox,
		now: time.Now,
	}
}

// ParseAPNsKey reads an APNs .p8 file: a PKCS #8 P-256 private key.
func ParseAPNsKey(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	k, err := parsePKCS8(pemBytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("push: APNs key is not a P-256 key")
	}
	return ec, nil
}

// providerToken returns the cached provider JWT, minting a new one when it is near its lifetime.
func (a *APNs) providerToken() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if a.jwt != "" && now.Sub(a.jwtMade) < apnsTokenLifetime {
		return a.jwt, nil
	}
	tok, err := signES256(a.key,
		map[string]string{"alg": "ES256", "kid": a.keyID},
		map[string]any{"iss": a.teamID, "iat": now.Unix()})
	if err != nil {
		return "", err
	}
	a.jwt, a.jwtMade = tok, now
	return tok, nil
}

func (a *APNs) dropProviderToken() {
	a.mu.Lock()
	a.jwt = ""
	a.mu.Unlock()
}

// collapseID is the apns-collapse-id of a mailbox's wakes: a hash of the mailbox id (43
// characters; APNs allows 64 bytes), so pushes for one device replace each other and Apple
// never receives the id itself.
func collapseID(mailbox string) string {
	sum := sha256.Sum256([]byte("glass.kagerou.piru.sync.push.collapse.v1\n" + mailbox))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

var apnsReason = regexp.MustCompile(`^[A-Za-z]{1,64}$`)

// Notify sends one background push to t.Token.
func (a *APNs) Notify(ctx context.Context, t Target) error {
	if !ValidToken(PlatformAPNs, t.Token) {
		return ErrUnregistered
	}
	jwt, err := a.providerToken()
	if err != nil {
		return err
	}
	base := a.production
	if t.Sandbox {
		base = a.sandbox
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+t.Token, bytes.NewReader(APNsPayload()))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-topic", a.topic)
	req.Header.Set("apns-push-type", "background")
	req.Header.Set("apns-priority", "5")
	// A day is long enough to reach a phone that was off overnight; APNs keeps only the latest
	// undelivered push per app and device, so wakes for one device coalesce.
	req.Header.Set("apns-expiration", strconv.FormatInt(a.now().Add(24*time.Hour).Unix(), 10))
	if t.Mailbox != "" {
		req.Header.Set("apns-collapse-id", collapseID(t.Mailbox))
	}
	req.Header.Set("content-type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("apns: %w", transportError(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var r struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(body, &r)
	reason := r.Reason
	if !apnsReason.MatchString(reason) {
		reason = "unknown"
	}
	switch {
	case resp.StatusCode == http.StatusGone,
		reason == "BadDeviceToken", reason == "DeviceTokenNotForTopic", reason == "Unregistered":
		return ErrUnregistered
	case reason == "ExpiredProviderToken", reason == "InvalidProviderToken":
		a.dropProviderToken()
	}
	return fmt.Errorf("apns: status %d, %s", resp.StatusCode, reason)
}

var (
	apnsTokenPattern = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	fcmTokenPattern  = regexp.MustCompile(`^[A-Za-z0-9_:\-]+$`)
)

// ValidToken reports whether token is shaped like a token of platform. It keeps anything that
// could change a request URL or body out of the store: an APNs token is hex, an FCM token
// base64url with colons.
func ValidToken(platform, token string) bool {
	switch platform {
	case PlatformAPNs:
		return len(token) >= 16 && len(token) <= 512 && apnsTokenPattern.MatchString(token)
	case PlatformFCM:
		return len(token) >= 16 && len(token) <= 4096 && fcmTokenPattern.MatchString(token)
	}
	return false
}
