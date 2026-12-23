// Package quark is a client of the Quark cloud drive web API. It works with file ids and
// caches nothing; path lookup and caching are up to the application.
package quark

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultDriveBase    = "https://drive-pc.quark.cn"
	defaultDownloadBase = "https://drive.quark.cn"
	defaultAccountBase  = "https://pan.quark.cn"

	userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
		"(KHTML, like Gecko) quark-cloud-drive/2.5.20 Chrome/100.0.4896.160 " +
		"Electron/18.3.5.4-b478491100 Safari/537.36 Channel/pckk_other_ch"

	requestTimeout = 30 * time.Second
	maxJSONBody    = 32 << 20
)

// Client calls the Quark API for one account. It is meant to be shared: the server
// rotates a cookie value on the way, and separate clients would overwrite each other.
type Client struct {
	http *http.Client

	driveBase, downloadBase, accountBase string

	mu         sync.Mutex
	cookie     string
	generation int // counts SetCookie calls
	onRotate   func(cookie string)
}

// Option adjusts a Client.
type Option func(*Client)

// WithBaseURL sends every call to one server; used by tests.
func WithBaseURL(base string) Option {
	return func(c *Client) { c.driveBase, c.downloadBase, c.accountBase = base, base, base }
}

// NewClient creates a client. onRotate, which may be nil, is called with the full
// cookie whenever the server rotates part of it, so that it can be stored. The calls come
// one at a time and in order; onRotate must not call the client.
func NewClient(cookie string, onRotate func(cookie string), opts ...Option) *Client {
	c := &Client{
		http: &http.Client{Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: requestTimeout,
			IdleConnTimeout:       60 * time.Second,
			MaxConnsPerHost:       8,
			MaxIdleConnsPerHost:   8,
			Protocols:             http1Only(),
		}},
		driveBase:    defaultDriveBase,
		downloadBase: defaultDownloadBase,
		accountBase:  defaultAccountBase,
		cookie:       strings.TrimSpace(cookie),
		onRotate:     onRotate,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

func http1Only() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	return p
}

// Cookie returns the current cookie.
func (c *Client) Cookie() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cookie
}

// SetCookie replaces the cookie, for example after the user signed in again.
func (c *Client) SetCookie(cookie string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cookie = strings.TrimSpace(cookie); cookie != c.cookie {
		c.cookie = cookie
		c.generation++
	}
}

func (c *Client) snapshot() (cookie string, generation int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cookie, c.generation
}

// rotate merges a rotated __puus value into the cookie and returns the cookie the response
// belongs to. If SetCookie replaced the cookie since the request was sent, the client
// keeps the new one.
func (c *Client) rotate(resp *http.Response, sent string, generation int) string {
	for _, ck := range resp.Cookies() {
		if ck.Name != "__puus" || ck.Value == "" {
			continue
		}
		sent = mergeCookie(sent, "__puus", ck.Value)
		c.mu.Lock()
		if generation == c.generation && c.cookie != "" {
			if merged := mergeCookie(c.cookie, "__puus", ck.Value); merged != c.cookie {
				c.cookie = merged
				if c.onRotate != nil {
					c.onRotate(merged)
				}
			}
		}
		c.mu.Unlock()
	}
	return sent
}

func mergeCookie(cookie, key, value string) string {
	var parts []string
	replaced := false
	for seg := range strings.SplitSeq(cookie, ";") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if k, _, ok := strings.Cut(seg, "="); ok && strings.TrimSpace(k) == key {
			seg = key + "=" + value
			replaced = true
		}
		parts = append(parts, seg)
	}
	if !replaced {
		parts = append(parts, key+"="+value)
	}
	return strings.Join(parts, "; ")
}

// Headers returns the request headers Quark servers expect, with the current cookie.
func (c *Client) Headers() http.Header { return headers(c.Cookie()) }

// contentHeaders are those a download link needs.
func contentHeaders(cookie string) http.Header {
	h := headers(cookie)
	h.Del("Origin")
	h.Del("Accept")
	return h
}

func headers(cookie string) http.Header {
	return http.Header{
		"Cookie":     {cookie},
		"User-Agent": {userAgent},
		"Referer":    {"https://pan.quark.cn/"},
		"Origin":     {"https://pan.quark.cn"},
		"Accept":     {"application/json, text/plain, */*"},
	}
}

// call performs one API request and decodes the response into out, which may be nil.
func (c *Client) call(ctx context.Context, method, endpoint string, params url.Values, body, out any) error {
	_, err := c.callCookie(ctx, method, endpoint, params, body, out)
	return err
}

// callCookie is like call and also returns the cookie the response belongs to.
func (c *Client) callCookie(ctx context.Context, method, endpoint string, params url.Values, body, out any) (string, error) {
	cookie, generation := c.snapshot()
	if cookie == "" {
		return "", &Error{Message: "Quark cookie is not configured", Status: http.StatusUnauthorized}
	}
	if params == nil {
		params = url.Values{}
	}
	params.Set("pr", "ucpro")
	params.Set("fr", "pc")

	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return "", err
		}
		payload = bytes.NewReader(b)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, requestTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint+"?"+params.Encode(), payload)
	if err != nil {
		return "", err
	}
	req.Header = headers(cookie)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", networkError(err)
	}
	defer resp.Body.Close()
	cookie = c.rotate(resp, cookie, generation)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONBody))
	if err != nil {
		return "", networkError(err)
	}
	if resp.StatusCode >= 400 {
		return "", &Error{Message: fmt.Sprintf("Quark HTTP %d: %s", resp.StatusCode, truncate(string(raw), 200)), Status: resp.StatusCode}
	}
	var envelope struct {
		Code    flexInt `json:"code"`
		Message string  `json:"message"`
		Msg     string  `json:"msg"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return "", &Error{Message: "Quark returned an unreadable response", Status: http.StatusBadGateway}
	}
	if envelope.Code != 0 {
		msg := envelope.Message
		if msg == "" {
			msg = envelope.Msg
		}
		if msg == "" {
			msg = fmt.Sprintf("Quark error %d", envelope.Code)
		}
		return "", &Error{Message: msg, Status: int(envelope.Code)}
	}
	if out == nil {
		return cookie, nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return "", &Error{Message: "Quark returned an unexpected response: " + err.Error(), Status: http.StatusBadGateway}
	}
	return cookie, nil
}

func networkError(err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	// The URL inside *url.Error can carry signed parameters; keep only the cause.
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return &Error{Message: "Quark request timed out: " + err.Error(), Status: http.StatusGatewayTimeout}
	}
	return &Error{Message: "Quark network error: " + err.Error(), Status: http.StatusBadGateway}
}

// flexInt accepts numbers, numeric strings, booleans and null; anything else is 0.
type flexInt int64

func (n *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	*n = 0
	if s == "true" {
		*n = 1
	} else if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		*n = flexInt(i)
	} else if f, err := strconv.ParseFloat(s, 64); err == nil {
		*n = flexInt(f)
	}
	return nil
}

// truncate returns at most n characters of s.
func truncate(s string, n int) string {
	for pos := range s {
		if n == 0 {
			return s[:pos]
		}
		n--
	}
	return s
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TestCookie checks whether the cookie is signed in. It never returns an error;
// message explains the outcome.
func (c *Client) TestCookie(ctx context.Context) (ok bool, message, nickname string) {
	for attempt := 1; ; attempt++ {
		var retry bool
		ok, message, nickname, retry = c.testCookieOnce(ctx)
		if !retry || attempt == 3 || sleep(ctx, time.Duration(attempt)*time.Second) != nil {
			return ok, message, nickname
		}
	}
}

func (c *Client) testCookieOnce(ctx context.Context) (ok bool, message, nickname string, retry bool) {
	cookie, generation := c.snapshot()
	if cookie == "" {
		return false, "Quark cookie is not configured", "", false
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.accountBase+"/account/info?fr=pc&platform=pc", nil)
	if err != nil {
		return false, "Connection error: " + err.Error(), "", false
	}
	req.Header = headers(cookie)
	resp, err := c.http.Do(req)
	if err != nil {
		return false, "Connection error: " + networkError(err).Error(), "", true
	}
	defer resp.Body.Close()
	c.rotate(resp, cookie, generation)
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return false, fmt.Sprintf("Cookie expired or invalid (HTTP %d)", resp.StatusCode), "", false
	case resp.StatusCode >= 400:
		return false, fmt.Sprintf("Connection error: HTTP %d", resp.StatusCode), "", resp.StatusCode >= 500
	}
	var body struct {
		Success any `json:"success"`
		Data    struct {
			Nickname string `json:"nickname"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBody)).Decode(&body); err != nil {
		slog.Debug("Quark account info was not readable.", "error", err)
	}
	nickname = strings.TrimSpace(body.Data.Nickname)
	if success, isBool := body.Success.(bool); nickname == "" || body.Success == nil || (isBool && !success) {
		return false, "Cookie expired or invalid (not signed in)", "", false
	}
	return true, "Connected as " + nickname, nickname, false
}
