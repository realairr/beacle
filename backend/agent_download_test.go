package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Proxy mode is the path an IPv6-only agent takes when it cannot reach
// GitHub itself: the backend fetches the asset and streams it through.
// The bytes must arrive untouched and read as a plain 200.
func TestFetchAndStreamAsset(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("fake-agent-binary-bytes"))
	}))
	defer upstream.Close()

	rec := httptest.NewRecorder()
	fetchAndStreamAsset(rec, upstream.URL)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != "fake-agent-binary-bytes" {
		t.Errorf("body = %q, want upstream bytes untouched", got)
	}
}

func TestFetchAndStreamAssetUpstreamError(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer upstream.Close()

	rec := httptest.NewRecorder()
	fetchAndStreamAsset(rec, upstream.URL)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 for a failed upstream fetch", rec.Code)
	}
}

// The default (non-proxy) behaviour stays a redirect: browsers and the
// installer script follow it to GitHub directly.
func TestHandleDownloadAgentRedirectsByDefault(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/download/agent?arch=arm64", nil)
	rec := httptest.NewRecorder()
	s.handleDownloadAgent(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 redirect", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "beacle-agent-arm64") {
		t.Errorf("redirect to %q, want the arm64 asset", loc)
	}
}

func TestDownloadAgentTag(t *testing.T) {
	rec := httptest.NewRecorder()
	(&Server{}).handleDownloadAgent(rec, httptest.NewRequest(http.MethodGet, "/download/agent?proxy=1&tag=../../../../a/b/releases/download/c", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatal(rec.Code)
	}
}
