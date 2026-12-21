package web

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// SPAHandler serves static files from staticDir and falls back to index.html for
// client-side routes (non-API GET requests without a file extension).
func SPAHandler(staticDir string, apiPrefixes []string) http.Handler {
	absRoot, _ := filepath.Abs(staticDir)
	fileServer := http.FileServer(http.Dir(staticDir))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}

		reqPath := path.Clean("/" + r.URL.Path)
		for _, prefix := range apiPrefixes {
			if strings.HasPrefix(reqPath, prefix) {
				WriteError(w, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
				return
			}
		}

		// Try serving an exact static asset first.
		rel := strings.TrimPrefix(reqPath, "/")
		if rel != "" && absRoot != "" {
			candidate := filepath.Join(absRoot, filepath.FromSlash(rel))
			if strings.HasPrefix(candidate, absRoot+string(os.PathSeparator)) {
				if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
					fileServer.ServeHTTP(w, r)
					return
				}
			}
		}

		// Do not mask missing files with an explicit extension (e.g. .js, .css, .png).
		if strings.Contains(path.Base(reqPath), ".") {
			http.NotFound(w, r)
			return
		}

		indexFile := filepath.Join(staticDir, "index.html")
		if _, err := os.Stat(indexFile); err != nil {
			WriteError(w, http.StatusNotFound, "STATIC_NOT_FOUND", "Frontend assets not found")
			return
		}
		http.ServeFile(w, r, indexFile)
	})
}
