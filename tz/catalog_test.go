package tz

import (
	"testing"
	"time"
)

func TestListAndParseTimeZones(t *testing.T) {
	opts := ListSupportedTimeZones(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC))
	if len(opts) < 10 {
		t.Fatalf("expected populated timezone catalog, got %d entries", len(opts))
	}

	var foundUTC, foundShanghai bool
	for _, o := range opts {
		if o.ID == "UTC" && o.Offset == "+00:00" && o.Label == "UTC (+00:00)" {
			foundUTC = true
		}
		if o.ID == "Asia/Shanghai" && o.Offset == "+08:00" {
			foundShanghai = true
		}
	}
	if !foundUTC || !foundShanghai {
		t.Fatalf("missing expected zones (UTC=%v, Shanghai=%v)", foundUTC, foundShanghai)
	}

	if _, err := ParseValidZone("America/New_York"); err != nil {
		t.Fatalf("ParseValidZone(America/New_York): %v", err)
	}
	if _, err := ParseValidZone("Invalid/Zone"); err == nil {
		t.Fatal("expected error for invalid zone")
	}
	if NormalizeLocale("zh-CN") != "zh" || NormalizeLocale("en-US") != "en" {
		t.Fatal("unexpected NormalizeLocale result")
	}
}
