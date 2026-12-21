package tz

import (
	"archive/zip"
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
)

// CommonTimeZoneIDs lists frequently selected IANA timezone identifiers.
var CommonTimeZoneIDs = []string{
	"UTC",
	"Asia/Shanghai",
	"Asia/Hong_Kong",
	"Asia/Taipei",
	"Asia/Singapore",
	"Asia/Tokyo",
	"Asia/Seoul",
	"Europe/London",
	"Europe/Berlin",
	"Europe/Paris",
	"Europe/Budapest",
	"America/New_York",
	"America/Chicago",
	"America/Los_Angeles",
	"Australia/Sydney",
}

// Option represents a formatted timezone entry.
type Option struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Offset string `json:"offset"`
}

var (
	zoneIDsOnce sync.Once
	zoneIDs     []string
)

// ListSupportedTimeZones returns canonical IANA timezones sorted by ID with offsets computed at ref.
func ListSupportedTimeZones(ref time.Time) []Option {
	if ref.IsZero() {
		ref = time.Now()
	}
	ids := loadZoneIDs()
	opts := make([]Option, 0, len(ids))
	for _, id := range ids {
		loc, err := time.LoadLocation(id)
		if err != nil {
			continue
		}
		_, offsetSec := ref.In(loc).Zone()
		formattedOffset := formatOffset(offsetSec)
		opts = append(opts, Option{
			ID:     id,
			Label:  fmt.Sprintf("%s (%s)", id, formattedOffset),
			Offset: formattedOffset,
		})
	}
	return opts
}

// ParseValidZone validates and loads a non-blank IANA timezone ID.
func ParseValidZone(name string) (*time.Location, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil, fmt.Errorf("tz: timezone is blank")
	}
	loc, err := time.LoadLocation(trimmed)
	if err != nil {
		return nil, fmt.Errorf("tz: unsupported timezone %q: %w", trimmed, err)
	}
	return loc, nil
}

// NormalizeLocale maps a language tag to "zh" or "en".
func NormalizeLocale(lang string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(lang)), "zh") {
		return "zh"
	}
	return "en"
}

func formatOffset(offsetSec int) string {
	sign := "+"
	if offsetSec < 0 {
		sign = "-"
		offsetSec = -offsetSec
	}
	hours := offsetSec / 3600
	minutes := (offsetSec % 3600) / 60
	return fmt.Sprintf("%s%02d:%02d", sign, hours, minutes)
}

func loadZoneIDs() []string {
	zoneIDsOnce.Do(func() {
		set := map[string]struct{}{
			"UTC": {},
			"GMT": {},
		}
		for _, id := range CommonTimeZoneIDs {
			set[id] = struct{}{}
		}

		// Prefer system zoneinfo tabs if available.
		for _, tabPath := range []string{"/usr/share/zoneinfo/zone1970.tab", "/usr/share/zoneinfo/zone.tab"} {
			if f, err := os.Open(tabPath); err == nil {
				scanner := bufio.NewScanner(f)
				for scanner.Scan() {
					line := strings.TrimSpace(scanner.Text())
					if line == "" || strings.HasPrefix(line, "#") {
						continue
					}
					fields := strings.Split(line, "\t")
					if len(fields) >= 3 && isCanonicalZoneID(fields[2]) {
						set[fields[2]] = struct{}{}
					}
				}
				_ = f.Close()
				if len(set) > 50 {
					break
				}
			}
		}

		// Fallback to Go's bundled tzdata zip if running in a minimal image without zone1970.tab.
		if len(set) <= 50 {
			if goroot := os.Getenv("GOROOT"); goroot != "" {
				if zr, err := zip.OpenReader(goroot + "/lib/time/zoneinfo.zip"); err == nil {
					for _, f := range zr.File {
						if !f.FileInfo().IsDir() && isCanonicalZoneID(f.Name) {
							set[f.Name] = struct{}{}
						}
					}
					_ = zr.Close()
				}
			}
		}

		out := make([]string, 0, len(set))
		for id := range set {
			out = append(out, id)
		}
		sort.Strings(out)
		zoneIDs = out
	})
	return zoneIDs
}

func isCanonicalZoneID(id string) bool {
	if id == "UTC" || id == "GMT" {
		return true
	}
	if len(id) <= 3 || strings.HasPrefix(id, "Etc/") {
		return false
	}
	return strings.Contains(id, "/")
}
