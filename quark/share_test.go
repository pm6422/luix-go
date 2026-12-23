package quark

import (
	"errors"
	"testing"
)

func TestParseShareURL(t *testing.T) {
	for _, c := range []struct{ raw, passcode, id, want string }{
		{"https://pan.quark.cn/s/abc123", "", "abc123", ""},
		{"pan.quark.cn/s/abc123?pwd=9xYz#/list", "", "abc123", "9xYz"},
		{"链接：https://pan.quark.cn/s/abc-1_2 提取码：a1B2", "", "abc-1_2", "a1B2"},
		{"https://pan.quark.cn/s/abc 密码 wxyz", "zzzz", "abc", "zzzz"},
		{"HTTPS://PAN.QUARK.CN/s/AbC pwd=1234", "", "AbC", "1234"},
		{"\u3000https://pan.quark.cn/s/abc?x=1\u3000提取码\u3000a1B2", "\u3000", "abc", "a1B2"},
	} {
		want := Share{URL: "https://pan.quark.cn/s/" + c.id, ID: c.id, Passcode: c.want}
		if got, err := ParseShareURL(c.raw, c.passcode); err != nil || got != want {
			t.Errorf("%q: got %+v, %v", c.raw, got, err)
		}
	}
	for _, raw := range []string{"", "https://example.com/s/abc"} {
		if _, err := ParseShareURL(raw, ""); !errors.Is(err, ErrShareURL) {
			t.Errorf("%q: %v", raw, err)
		}
	}
}
