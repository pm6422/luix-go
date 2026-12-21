package banner

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// InitLogger configures the global slog default logger with clean structured text output.
func InitLogger(level string) {
	lvl := slog.LevelInfo
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	}
	handler := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: lvl,
	})
	slog.SetDefault(slog.New(handler))
}

// StartupInfo holds runtime metadata rendered in the startup summary box.
type StartupInfo struct {
	AppName     string
	Protocol    string
	Port        int
	ContextPath string
	Profiles    string
	AuthMode    string
	LogLevel    string
}

// FormatStartup formats a runtime summary box aligned 1:1 with Java StartupBannerLogger.
func FormatStartup(info StartupInfo) string {
	appName := strings.TrimSpace(info.AppName)
	if appName == "" {
		appName = "application"
	}
	protocol := strings.TrimSpace(info.Protocol)
	if protocol == "" {
		protocol = "http"
	}
	contextPath := strings.TrimSpace(info.ContextPath)
	if contextPath == "/" {
		contextPath = ""
	}
	profiles := strings.TrimSpace(info.Profiles)
	if profiles == "" {
		profiles = "default"
	}
	logLevel := strings.ToUpper(strings.TrimSpace(info.LogLevel))
	if logLevel == "" {
		logLevel = "INFO"
	}

	hostAddr := resolveHostAddress()
	pid := os.Getpid()
	timezone := resolveTimezone()

	line := strings.Repeat("-", 82)
	var sb strings.Builder
	sb.WriteString("Application is running:\n")
	sb.WriteString(line)
	sb.WriteByte('\n')

	writeRow := func(label, value string) {
		fmt.Fprintf(&sb, "    %-17s%s\n", label+":", value)
	}

	writeRow("Application", appName)
	writeRow("Local URL", fmt.Sprintf("%s://localhost:%d%s", protocol, info.Port, contextPath))
	writeRow("External URL", fmt.Sprintf("%s://%s:%d%s", protocol, hostAddr, info.Port, contextPath))
	writeRow("Profiles", profiles)
	if authMode := strings.TrimSpace(info.AuthMode); authMode != "" {
		writeRow("Auth mode", authMode)
	}
	writeRow("PID", fmt.Sprintf("%d", pid))
	writeRow("Charset", "UTF-8")
	writeRow("Timezone", timezone)
	writeRow("Log level", logLevel)
	sb.WriteString(line)
	return sb.String()
}

// LogStartup prints the aligned startup summary box to stdout.
func LogStartup(info StartupInfo) {
	fmt.Printf("\n%s\n\n", FormatStartup(info))
}

func resolveHostAddress() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP.IsLoopback() {
			continue
		}
		if ip4 := ipNet.IP.To4(); ip4 != nil {
			return ip4.String()
		}
	}
	return "127.0.0.1"
}

func resolveTimezone() string {
	if tz := strings.TrimSpace(os.Getenv("TZ")); tz != "" {
		return tz
	}
	if raw, err := os.ReadFile("/etc/timezone"); err == nil {
		if tz := strings.TrimSpace(string(raw)); tz != "" {
			return tz
		}
	}
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		const marker = "zoneinfo/"
		if idx := strings.Index(target, marker); idx >= 0 {
			if tz := strings.TrimSpace(target[idx+len(marker):]); tz != "" {
				return tz
			}
		}
		if base := filepath.Base(target); base != "" && base != "." {
			return base
		}
	}
	return time.Now().Location().String()
}
