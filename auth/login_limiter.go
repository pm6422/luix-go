package auth

import (
	"net"
	"sync"
	"time"
)

const (
	loginWindow             = time.Minute
	maxLoginFailuresPerAddr = 5
	// Client addresses can be forged through proxy headers, so all failures together are limited too.
	maxLoginFailures = 30
)

// loginLimiter blocks sign-in for the rest of the minute after too many wrong passwords.
type loginLimiter struct {
	mu          sync.Mutex
	windowStart time.Time
	total       int
	byAddr      map[string]int
}

func (l *loginLimiter) allow(addr string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(now)
	return l.total < maxLoginFailures && l.byAddr[hostOf(addr)] < maxLoginFailuresPerAddr
}

func (l *loginLimiter) fail(addr string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(now)
	l.total++
	l.byAddr[hostOf(addr)]++
}

func (l *loginLimiter) roll(now time.Time) {
	if l.byAddr == nil || now.Sub(l.windowStart) >= loginWindow {
		l.windowStart, l.total, l.byAddr = now, 0, make(map[string]int)
	}
}

func hostOf(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}
