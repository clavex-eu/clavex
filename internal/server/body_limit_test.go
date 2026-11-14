package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Exercise GO-2026-6859 through a real HTTP/1 connection: a bounded body
// read may exceed the limit concurrently with the handler writing headers.
func TestHTTPBodyLimitConcurrentHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 8)
		done := make(chan struct{})
		go func() { defer close(done); _, _ = io.Copy(io.Discard, r.Body) }()
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		<-done
	}))
	defer srv.Close()
	for i := 0; i < 100; i++ {
		res, err := srv.Client().Post(srv.URL, "text/plain", strings.NewReader(strings.Repeat("x", 1024)))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status %d", res.StatusCode)
		}
	}
}
