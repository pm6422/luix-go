package ntfy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultServerURL      = "https://ntfy.sh"
	DefaultRequestTimeout = 10 * time.Second
)

// Error represents a failure publishing to an ntfy server.
type Error struct {
	StatusCode int
	Message    string
	Err        error
}

func (e *Error) Error() string {
	return e.Message
}

func (e *Error) Unwrap() error {
	return e.Err
}

// Action represents an interactive button attached to an ntfy message.
type Action struct {
	Action string `json:"action"`
	Label  string `json:"label"`
	URL    string `json:"url"`
	Clear  bool   `json:"clear,omitempty"`
}

// ViewAction creates a "view" action button that opens url.
func ViewAction(label, targetURL string) Action {
	return Action{
		Action: "view",
		Label:  label,
		URL:    targetURL,
	}
}

// Message represents an ntfy JSON publish payload.
type Message struct {
	Topic    string   `json:"topic"`
	Title    string   `json:"title,omitempty"`
	Message  string   `json:"message,omitempty"`
	Priority int      `json:"priority,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Icon     string   `json:"icon,omitempty"`
	Click    string   `json:"click,omitempty"`
	Actions  []Action `json:"actions,omitempty"`
}

// Client is a lightweight ntfy JSON API publisher using standard net/http.
type Client struct {
	httpClient       *http.Client
	defaultServerURL string
	defaultToken     string
}

// Option customizes a Client.
type Option func(*Client)

// WithHTTPClient overrides the underlying http.Client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithTimeout overrides the HTTP request timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.httpClient.Timeout = d
		}
	}
}

// NewClient creates an ntfy Client with optional default server URL and Bearer token.
func NewClient(serverURL, bearerToken string, opts ...Option) *Client {
	c := &Client{
		httpClient: &http.Client{
			Timeout: DefaultRequestTimeout,
		},
		defaultServerURL: normalizeServerURL(serverURL),
		defaultToken:     strings.TrimSpace(bearerToken),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// Publish sends msg to the client's default server URL using its default Bearer token.
func (c *Client) Publish(ctx context.Context, msg Message) error {
	return c.PublishTo(ctx, c.defaultServerURL, c.defaultToken, msg)
}

// PublishTo sends msg to an explicit ntfy server URL and optional Bearer token.
func (c *Client) PublishTo(ctx context.Context, serverURL, bearerToken string, msg Message) error {
	if strings.TrimSpace(msg.Topic) == "" {
		return errors.New("ntfy: topic is required")
	}
	msg.Topic = strings.TrimSpace(msg.Topic)

	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("ntfy: marshal payload: %w", err)
	}

	target := normalizeServerURL(serverURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return &Error{Message: "ntfy request invalid: " + err.Error(), Err: err}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if tok := strings.TrimSpace(bearerToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return &Error{Message: "ntfy network request failed: " + err.Error(), Err: err}
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &Error{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("ntfy returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody))),
		}
	}
	return nil
}

// DeriveIconURL returns an absolute icon URL on the same origin as actionURL,
// returning "" when actionURL is blank, invalid, or points to localhost/loopback.
func DeriveIconURL(actionURL, iconPath string) string {
	actionURL = strings.TrimSpace(actionURL)
	iconPath = strings.TrimSpace(iconPath)
	if actionURL == "" || iconPath == "" {
		return ""
	}
	u, err := url.Parse(actionURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return ""
	}
	if !strings.HasPrefix(iconPath, "/") {
		iconPath = "/" + iconPath
	}
	return u.Scheme + "://" + u.Host + iconPath
}

func normalizeServerURL(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return DefaultServerURL
	}
	return trimmed
}
