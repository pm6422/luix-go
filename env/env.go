// Package env reads the configuration of an application from environment variables and collects
// everything that is wrong with it, so that a start fails once with the complete list.
package env

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

// Env reads variables. Surrounding spaces are ignored, and an empty variable counts as not set.
// Problems name the variable but never its value, which may be a secret.
type Env struct {
	lookup   func(string) (string, bool)
	problems []string
}

// Load reads the process environment, completed by the file .env when there is one.
func Load() *Env {
	e := New(os.LookupEnv)
	if err := godotenv.Load(".env"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		e.Problem("the file .env cannot be read")
	}
	return e
}

// New reads variables through lookup, for example from a map in tests.
func New(lookup func(string) (string, bool)) *Env {
	return &Env{lookup: lookup}
}

// String returns a variable, or def when it is not set.
func (e *Env) String(key, def string) string {
	raw, _ := e.lookup(key)
	if value := strings.TrimSpace(raw); value != "" {
		return value
	}
	return def
}

// Secret returns a password or key exactly as it is written, because its spaces may be intended.
func (e *Env) Secret(key, def string) string {
	if raw, _ := e.lookup(key); strings.TrimSpace(raw) != "" {
		return raw
	}
	return def
}

// Required returns a variable that must be set.
func (e *Env) Required(key string) string {
	value := e.String(key, "")
	if value == "" {
		e.Problem("%s is required", key)
	}
	return value
}

// OneOf returns a variable in lower case that must be one of the options.
func (e *Env) OneOf(key, def string, options ...string) string {
	value := strings.ToLower(e.String(key, def))
	if !slices.Contains(options, value) {
		e.Problem("%s must be one of: %s", key, strings.Join(options, ", "))
	}
	return value
}

// Int returns a number between least and most.
func (e *Env) Int(key string, def, least, most int) int {
	raw := e.String(key, "")
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < least || n > most {
		e.Problem("%s must be a number between %d and %d", key, least, most)
		return def
	}
	return n
}

// Bool returns a switch, which is written as true or false.
func (e *Env) Bool(key string, def bool) bool {
	raw := e.String(key, "")
	if raw == "" {
		return def
	}
	value, err := strconv.ParseBool(strings.ToLower(raw))
	if err != nil {
		e.Problem("%s must be true or false", key)
		return def
	}
	return value
}

// List returns the parts of a comma-separated variable without the empty ones.
func (e *Env) List(key, def string) []string {
	var parts []string
	for part := range strings.SplitSeq(e.String(key, def), ",") {
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}

// Origin returns the public address of an application without a trailing slash. It has no path,
// because the applications are served at the root of their host. An empty def makes it required.
func (e *Env) Origin(key, def string) string {
	value := strings.TrimRight(e.String(key, def), "/")
	if value == "" {
		e.Problem("%s is required", key)
		return ""
	}
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		e.Problem("%s must look like https://app.example.com", key)
	}
	return value
}

// Problem adds something else that is wrong.
func (e *Env) Problem(format string, args ...any) {
	e.problems = append(e.problems, fmt.Sprintf(format, args...))
}

// Err returns all problems as one error, or nil when there are none.
func (e *Env) Err() error {
	if len(e.problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(e.problems, "; "))
}
