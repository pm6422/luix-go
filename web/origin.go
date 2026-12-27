package web

import "net/url"

// Origin returns the scheme and host of an address, such as "https://passport.example.com" for
// "https://passport.example.com/oidc", or "" when it has none.
func Origin(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
