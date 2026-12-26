package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestFetchVerified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("binary")) }))
	defer srv.Close()
	sum := sha256.Sum256([]byte("binary"))
	dst := filepath.Join(t.TempDir(), "bin")
	if _, err := fetchVerified(srv.Client(), srv.URL, dst, "sha256:"+hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "sha256:00"} {
		if _, err := fetchVerified(srv.Client(), srv.URL, dst, bad); err == nil {
			t.Fatalf("digest %q accepted", bad)
		}
	}
}
