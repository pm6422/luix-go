package dev

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ViteConfig configures automatic Vite dev server startup in local development.
type ViteConfig struct {
	Enabled bool
	Dir     string
	Port    int
	Command []string
}

// ViteLauncher manages a child Vite dev server process tied to the backend lifecycle.
type ViteLauncher struct {
	cfg   ViteConfig
	uiDir string

	mu   sync.Mutex
	cmd  *exec.Cmd
	done chan struct{}
}

// NewViteLauncher constructs a ViteLauncher resolving Dir directly or relative to parent directory.
func NewViteLauncher(cfg ViteConfig) *ViteLauncher {
	if len(cfg.Command) == 0 {
		cfg.Command = []string{"npm", "run", "dev"}
	}
	return &ViteLauncher{
		cfg:   cfg,
		uiDir: resolveUIDir(cfg.Dir),
	}
}

// UIDir returns the resolved frontend directory.
func (l *ViteLauncher) UIDir() string {
	return l.uiDir
}

// Start launches the Vite dev server if enabled, package.json exists, and Port is not already open.
func (l *ViteLauncher) Start() {
	if !l.cfg.Enabled {
		return
	}
	pkgJSON := filepath.Join(l.uiDir, "package.json")
	if _, err := os.Stat(pkgJSON); err != nil {
		slog.Warn("Skipped starting the Vite dev server: package.json was not found.", "dir", l.uiDir)
		return
	}
	if l.cfg.Port > 0 && isPortOpen(l.cfg.Port) {
		slog.Info("Vite dev server is already running.", "url", fmt.Sprintf("http://localhost:%d", l.cfg.Port))
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cmd != nil && l.cmd.Process != nil {
		return
	}

	cmd := exec.Command(l.cfg.Command[0], l.cfg.Command[1:]...)
	cmd.Dir = l.uiDir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		slog.Warn("Failed to read the output of the Vite dev server.", "err", err)
		return
	}
	cmd.Stderr = cmd.Stdout

	if l.cfg.Port > 0 {
		slog.Info("Starting the Vite dev server...", "dir", l.uiDir, "url", fmt.Sprintf("http://localhost:%d", l.cfg.Port))
	} else {
		slog.Info("Starting the Vite dev server...", "dir", l.uiDir)
	}
	if err := cmd.Start(); err != nil {
		slog.Warn("Failed to start the Vite dev server.", "err", err)
		return
	}

	done := make(chan struct{})
	l.cmd = cmd
	l.done = done

	go streamLogs(stdout)
	go func() {
		defer close(done)
		_ = cmd.Wait()
	}()
}

// Stop terminates the managed Vite process group cleanly (SIGTERM, falling back to SIGKILL after 3s).
func (l *ViteLauncher) Stop() {
	l.mu.Lock()
	cmd := l.cmd
	done := l.done
	l.cmd = nil
	l.done = nil
	l.mu.Unlock()

	if cmd == nil || cmd.Process == nil {
		return
	}

	slog.Info("Stopping the Vite dev server...")
	pgid := cmd.Process.Pid
	_ = syscall.Kill(-pgid, syscall.SIGTERM)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
	}
}

func resolveUIDir(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		dir = "ui"
	}
	direct, err := filepath.Abs(dir)
	if err != nil {
		direct = dir
	}
	if _, err := os.Stat(filepath.Join(direct, "package.json")); err == nil || filepath.IsAbs(dir) {
		return filepath.Clean(direct)
	}
	sibling, err := filepath.Abs(filepath.Join("..", dir))
	if err == nil {
		if _, err := os.Stat(filepath.Join(sibling, "package.json")); err == nil {
			return filepath.Clean(sibling)
		}
	}
	return filepath.Clean(direct)
}

func isPortOpen(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func streamLogs(r io.Reader) {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			slog.Info("[vite] " + line)
		}
	}
}
