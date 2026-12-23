package quark

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// ErrShareURL reports text that contains no Quark share link.
var ErrShareURL = errors.New("Invalid Quark share URL (expected https://pan.quark.cn/s/...)")

// spaces matches every Unicode space inside a character class; \s is ASCII only, and
// pasted Chinese text often has full-width spaces.
const spaces = `\t-\r\x1c-\x20\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

var (
	shareURLRe = regexp.MustCompile(`(?i)(?:https?://)?(?:[a-z0-9-]+\.)?quark\.cn/s/([A-Za-z0-9_-]+)(?:\?[^` + spaces + `#]*)?`)
	passcodeRe = regexp.MustCompile(`(?i)(?:提取码|密码|pwd)[` + spaces + `]*[:：=]?[` + spaces + `]*([A-Za-z0-9]{4})`)
)

// Share identifies a Quark share link.
type Share struct {
	URL      string // normalized
	ID       string
	Passcode string
}

// ParseShareURL finds a share link in pasted text. An explicit passcode wins over one
// in the link, which wins over one in the surrounding text.
func ParseShareURL(raw, passcode string) (Share, error) {
	text := trimSpace(raw)
	m := shareURLRe.FindStringSubmatch(text)
	if m == nil {
		return Share{}, ErrShareURL
	}
	passcode = trimSpace(passcode)
	if passcode == "" {
		if _, query, ok := strings.Cut(m[0], "?"); ok {
			values, _ := url.ParseQuery(query)
			passcode = strings.TrimSpace(values.Get("pwd"))
		}
	}
	if passcode == "" {
		if pm := passcodeRe.FindStringSubmatch(text); pm != nil {
			passcode = pm[1]
		}
	}
	return Share{URL: "https://pan.quark.cn/s/" + m[1], ID: m[1], Passcode: passcode}, nil
}

func trimSpace(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) })
}
