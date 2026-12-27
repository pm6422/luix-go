package env

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func of(values map[string]string) *Env {
	return New(func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	})
}

func TestValues(t *testing.T) {
	e := of(map[string]string{
		"TEXT": " a ", "BLANK": "  ", "MODE": "OIDC", "PORT": " 80 ", "ON": "True", "LIST": "a, ,b ", "URL": "https://x.dev:8443/",
	})
	if e.String("TEXT", "") != "a" || e.String("BLANK", "def") != "def" || e.Required("TEXT") != "a" || e.Secret("TEXT", "") != " a " || e.Secret("BLANK", "def") != "def" || e.OneOf("MODE", "local", "local", "oidc") != "oidc" ||
		e.Int("PORT", 1, 1, 65535) != 80 || e.Int("BLANK", 7, 1, 9) != 7 || !e.Bool("ON", false) || !e.Bool("BLANK", true) ||
		!slices.Equal(e.List("LIST", ""), []string{"a", "b"}) || !slices.Equal(e.List("BLANK", "c"), []string{"c"}) ||
		e.Origin("URL", "") != "https://x.dev:8443" || e.Origin("NONE", "http://localhost:1") != "http://localhost:1" {
		t.Error("unexpected value")
	}
	if err := e.Err(); err != nil {
		t.Error(err)
	}
}

func TestProblems(t *testing.T) {
	e := of(map[string]string{
		"MODE": "secret1", "WORD": "secret2", "LOW": "0", "HIGH": "10", "SWITCH": "secret3", "PATH_URL": "https://x.dev/secret4", "BARE_URL": "x.dev",
	})
	e.Required("MISSING")
	e.OneOf("MODE", "a", "a", "b")
	e.Int("WORD", 1, 1, 9)
	e.Int("LOW", 1, 1, 9)
	e.Int("HIGH", 1, 1, 9)
	e.Bool("SWITCH", false)
	e.Origin("PATH_URL", "")
	e.Origin("BARE_URL", "")
	e.Origin("NO_URL", "")
	e.Problem("A and %s are equal", "B")
	got := e.Err().Error()
	for _, want := range []string{"MISSING is required", "MODE must be one of: a, b", "WORD must be a number between 1 and 9", "LOW", "HIGH", "SWITCH", "PATH_URL", "BARE_URL", "NO_URL is required", "A and B are equal"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing in %q", want, got)
		}
	}
	if strings.Contains(got, "secret") {
		t.Errorf("the values are shown: %q", got)
	}
}

func TestLoad(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := Load().Err(); err != nil {
		t.Errorf("without a file: %v", err)
	}
	t.Setenv("LUIX_ENV_TEST_A", "process")
	t.Setenv("LUIX_ENV_TEST_B", "") // restores the variable after the test
	_ = os.Unsetenv("LUIX_ENV_TEST_B")
	if err := os.WriteFile(".env", []byte("LUIX_ENV_TEST_A=file\nLUIX_ENV_TEST_B=file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := Load()
	if a, b := e.String("LUIX_ENV_TEST_A", ""), e.String("LUIX_ENV_TEST_B", ""); a != "process" || b != "file" || e.Err() != nil {
		t.Errorf("got %q, %q, %v", a, b, e.Err())
	}
}
