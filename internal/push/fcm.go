package push

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	fcmTokenURL = "https://oauth2.googleapis.com/token"
	fcmScope    = "https://www.googleapis.com/auth/firebase.messaging"
	fcmSendURL  = "https://fcm.googleapis.com/v1/projects/%s/messages:send"
)

// ServiceAccount is the part of a Google service-account JSON key that FCM needs.
type ServiceAccount struct {
	Type        string `json:"type"`
	ProjectID   string `json:"project_id"`
	PrivateKey  string `json:"private_key"`
	ClientEmail string `json:"client_email"`
	TokenURI    string `json:"token_uri"`
}

// FCMMessage is the HTTP v1 request body for one push: a data message with no fields,
// collapsed so a device that was offline gets one wake, at normal priority (APNs priority 5's
// counterpart).
func FCMMessage(token string) ([]byte, error) {
	type android struct {
		CollapseKey string `json:"collapse_key"`
		Priority    string `json:"priority"`
		TTL         string `json:"ttl"`
	}
	type message struct {
		Token   string            `json:"token"`
		Data    map[string]string `json:"data"`
		Android android           `json:"android"`
	}
	return json.Marshal(map[string]message{"message": {
		Token:   token,
		Data:    map[string]string{},
		Android: android{CollapseKey: "piru.sync", Priority: "NORMAL", TTL: "86400s"},
	}})
}

// FCM sends data messages through the Firebase Cloud Messaging HTTP v1 API, authenticating
// with an OAuth access token minted from a service-account key.
type FCM struct {
	email    string
	key      *rsa.PrivateKey
	tokenURL string
	sendURL  string
	client   *http.Client
	now      func() time.Time

	mu        sync.Mutex
	access    string
	accessExp time.Time
}

// NewFCM loads the service-account JSON key at path.
func NewFCM(path string) (*FCM, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("push: reading FCM service account: %w", err)
	}
	var sa ServiceAccount
	if err := json.Unmarshal(raw, &sa); err != nil {
		return nil, fmt.Errorf("push: FCM service account is not JSON: %w", err)
	}
	return newFCM(sa, &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
			IdleConnTimeout:   5 * time.Minute,
		},
	})
}

var projectIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,61}[a-z0-9]$`)

func newFCM(sa ServiceAccount, client *http.Client) (*FCM, error) {
	if sa.Type != "service_account" || sa.ClientEmail == "" || sa.PrivateKey == "" {
		return nil, errors.New("push: FCM key is not a service account key")
	}
	if !projectIDPattern.MatchString(sa.ProjectID) {
		return nil, errors.New("push: FCM service account has no valid project_id")
	}
	// The assertion is sent only to Google's token endpoint, whatever the file says, so a
	// tampered key file cannot send it elsewhere.
	if sa.TokenURI != "" && sa.TokenURI != fcmTokenURL {
		return nil, fmt.Errorf("push: unexpected token_uri in FCM service account")
	}
	k, err := parsePKCS8([]byte(sa.PrivateKey))
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("push: FCM key is not an RSA key")
	}
	return &FCM{
		email: sa.ClientEmail, key: rk,
		tokenURL: fcmTokenURL,
		sendURL:  fmt.Sprintf(fcmSendURL, sa.ProjectID),
		client:   client,
		now:      time.Now,
	}, nil
}

// assertion is the signed JWT exchanged for an access token (RFC 7523).
func (f *FCM) assertion() (string, error) {
	now := f.now().Unix()
	return signRS256(f.key,
		map[string]string{"alg": "RS256", "typ": "JWT"},
		map[string]any{
			"iss":   f.email,
			"scope": fcmScope,
			"aud":   f.tokenURL,
			"iat":   now,
			"exp":   now + 3600,
		})
}

func (f *FCM) accessToken(ctx context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.access != "" && f.now().Before(f.accessExp) {
		return f.access, nil
	}
	jwt, err := f.assertion()
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {jwt},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	resp, err := f.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fcm: token exchange: %w", transportError(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fcm: token exchange status %d", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.AccessToken == "" {
		return "", errors.New("fcm: token exchange returned no access token")
	}
	if tok.ExpiresIn <= 120 {
		tok.ExpiresIn = 120
	}
	f.access = tok.AccessToken
	f.accessExp = f.now().Add(time.Duration(tok.ExpiresIn-60) * time.Second)
	return f.access, nil
}

func (f *FCM) dropAccessToken() {
	f.mu.Lock()
	f.access = ""
	f.mu.Unlock()
}

// Notify sends one data message to t.Token.
func (f *FCM) Notify(ctx context.Context, t Target) error {
	if !ValidToken(PlatformFCM, t.Token) {
		return ErrUnregistered
	}
	access, err := f.accessToken(ctx)
	if err != nil {
		return err
	}
	body, err := FCMMessage(t.Token)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.sendURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "Bearer "+access)
	req.Header.Set("content-type", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return fmt.Errorf("fcm: %w", transportError(err))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var e struct {
		Error struct {
			Status  string `json:"status"`
			Details []struct {
				ErrorCode string `json:"errorCode"`
			} `json:"details"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	for _, d := range e.Error.Details {
		if d.ErrorCode == "UNREGISTERED" {
			return ErrUnregistered
		}
	}
	if resp.StatusCode == http.StatusNotFound {
		return ErrUnregistered
	}
	if resp.StatusCode == http.StatusUnauthorized {
		f.dropAccessToken()
	}
	status := e.Error.Status
	if !apnsReason.MatchString(strings.ReplaceAll(status, "_", "")) {
		status = "unknown"
	}
	return fmt.Errorf("fcm: status %d, %s", resp.StatusCode, status)
}
