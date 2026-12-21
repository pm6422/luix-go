package dev

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestViteLauncherDirResolutionAndSkips(t *testing.T) {
	tmp := t.TempDir()
	uiDir := filepath.Join(tmp, "my-ui")
	if err := os.MkdirAll(uiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uiDir, "package.json"), []byte(`{"name":"ui"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Absolute dir resolution
	launcher := NewViteLauncher(ViteConfig{Enabled: true, Dir: uiDir})
	if launcher.UIDir() != uiDir {
		t.Fatalf("UIDir() = %q, want %q", launcher.UIDir(), uiDir)
	}

	// Disabled launcher is a no-op
	disabled := NewViteLauncher(ViteConfig{Enabled: false, Dir: uiDir})
	disabled.Start()
	disabled.Stop()

	// Missing package.json skips cleanly
	missing := NewViteLauncher(ViteConfig{Enabled: true, Dir: filepath.Join(tmp, "nonexistent")})
	missing.Start()
	missing.Stop()

	// Already-open port skips spawning duplicate process
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	alreadyOpen := NewViteLauncher(ViteConfig{
		Enabled: true,
		Dir:     uiDir,
		Port:    port,
		Command: []string{"false"}, // would fail immediately if executed
	})
	alreadyOpen.Start()
	if alreadyOpen.cmd != nil {
		t.Fatal("expected Start() to skip launching when port is already open")
	}
}
