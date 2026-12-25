package auth

import (
	"fmt"
	"testing"
	"time"
)

func TestLoginLimiter(t *testing.T) {
	var l loginLimiter
	now := time.Now()
	for range maxLoginFailuresPerAddr {
		if !l.allow("1.1.1.1:100", now) {
			t.Fatal("blocked too early")
		}
		l.fail("1.1.1.1:100", now)
	}
	if l.allow("1.1.1.1:200", now) || !l.allow("2.2.2.2:100", now) {
		t.Fatal("only the failing address should be blocked")
	}
	for i := range maxLoginFailures {
		l.fail(fmt.Sprintf("3.3.3.%d", i), now)
	}
	if l.allow("2.2.2.2:100", now) {
		t.Fatal("changing addresses must not avoid the limit")
	}
	if !l.allow("1.1.1.1:100", now.Add(loginWindow)) {
		t.Fatal("still blocked after the window")
	}
}
