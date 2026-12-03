package main

import (
	"bytes"
	"flag"
	"fmt"
	"html"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Standalone local mock HTTP redirect server for E2E, k6 load testing, and DAST stands.
// Never sends traffic to external internet hosts.
func main() {
	addr := flag.String("addr", "127.0.0.1:18081", "Mock target listen address")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("mock-ok"))
	})

	// /chain/{n} produces n sequential 301/302/307 hops ending at /final
	mux.HandleFunc("/chain/", func(w http.ResponseWriter, r *http.Request) {
		remStr := strings.TrimPrefix(r.URL.Path, "/chain/")
		rem, err := strconv.Atoi(remStr)
		if err != nil || rem <= 0 {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		if rem == 1 {
			w.Header().Set("X-Mock-Hop", "last")
			w.Header().Set("Set-Cookie", "track_id=demo123; Path=/")
			http.Redirect(w, r, "/final", http.StatusMovedPermanently)
			return
		}
		code := http.StatusMovedPermanently
		switch rem % 3 {
		case 1:
			code = http.StatusFound
		case 2:
			code = http.StatusTemporaryRedirect
		}
		w.Header().Set("X-Mock-Hop", strconv.Itoa(rem))
		http.Redirect(w, r, fmt.Sprintf("/chain/%d", rem-1), code)
	})

	// /loop/a <-> /loop/b creates a deterministic redirect loop (FR-05, AC-01)
	mux.HandleFunc("/loop/a", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop/b", http.StatusFound)
	})
	mux.HandleFunc("/loop/b", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop/a", http.StatusFound)
	})

	// /meta-refresh tests HTML <meta http-equiv="refresh"> parsing (CL-1)
	mux.HandleFunc("/meta-refresh", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<!doctype html><html><head><meta http-equiv="refresh" content="0;url=/final"></head><body>Redirecting...</body></html>`))
	})

	// /big-body returns 512 KB payload to test 256 KB io.LimitReader cap (NFR-04 / D-2)
	bigPayload := bytes.Repeat([]byte("A"), 512*1024)
	mux.HandleFunc("/big-body", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bigPayload)
	})

	// /slow delays response for 4 seconds to test timeout enforcement (NFR-02)
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(4 * time.Second):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("slow-done"))
		case <-r.Context().Done():
		}
	})

	// /echo-ua reflects the received User-Agent header safely (FR-09; remediates gosec G705)
	mux.HandleFunc("/echo-ua", func(w http.ResponseWriter, r *http.Request) {
		safeUA := html.EscapeString(r.UserAgent())
		w.Header().Set("X-Received-UA", safeUA)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "UA=%s", safeUA)
	})

	// /final terminal destination
	mux.HandleFunc("/final", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "MockTarget/1.0")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body><h1>Final Landing Page</h1></body></html>"))
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("MockTarget server listening on http://%s", *addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("mocktarget failed: %v", err)
	}
}
