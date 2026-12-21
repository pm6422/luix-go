package banner

import (
	"strings"
	"testing"
)

func TestFormatStartupAlignmentAndFields(t *testing.T) {
	out := FormatStartup(StartupInfo{
		AppName:  "luix-scheduler",
		Port:     3005,
		Profiles: "dev",
		AuthMode: "oidc",
		LogLevel: "info",
	})

	if strings.Contains(out, "(Go)") {
		t.Fatalf("banner must not contain (Go) suffix:\n%s", out)
	}

	requiredLabels := []string{
		"Application:",
		"Local URL:",
		"External URL:",
		"Profiles:",
		"Auth mode:",
		"PID:",
		"Charset:",
		"Timezone:",
		"Log level:",
	}

	expectedCol := -1
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "    ") {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			t.Fatalf("missing colon in row: %q", line)
		}
		rest := line[colon+1:]
		trimmed := strings.TrimLeft(rest, " ")
		if trimmed == "" {
			t.Fatalf("empty value in row: %q", line)
		}
		col := len(line) - len(trimmed)
		if expectedCol == -1 {
			expectedCol = col
		} else if col != expectedCol {
			t.Fatalf("value column misaligned in row %q: got col %d, want %d\n%s", line, col, expectedCol, out)
		}
	}

	for _, label := range requiredLabels {
		if !strings.Contains(out, label) {
			t.Fatalf("missing label %q in banner:\n%s", label, out)
		}
	}
}
