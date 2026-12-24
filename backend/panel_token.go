package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// The panel API runs commands on every server, and on loopback any program
// on this computer can reach it. The desktop app proves itself with a token
// from the data directory, which only this user can read. It is not a wall
// against software running as the same user (that can read the file too): it
// keeps out other accounts, and an AI agent has to use its own MCP token,
// with the limits set for it, rather than find an open door.

const panelTokenFile = "panel_token"

func loadPanelToken(dataDir string) (string, error) {
	p := filepath.Join(dataDir, panelTokenFile)
	b, err := os.ReadFile(p)
	if err == nil {
		if t := strings.TrimSpace(string(b)); len(t) >= 32 {
			return t, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("panel token: %w", err)
	}
	t := newToken()
	if err := os.WriteFile(p, []byte(t), 0o600); err != nil {
		return "", fmt.Errorf("panel token: %w", err)
	}
	return t, nil
}

// panelOpen are the routes with their own credentials, or none to protect.
func panelOpen(path string) bool {
	switch path {
	case "/agent/ws", "/install", "/download/agent", "/download/agent/version", "/api/health", "/mcp":
		return true
	}
	return false
}

func requirePanelToken(token string, next http.Handler) http.Handler {
	want := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !panelOpen(r.URL.Path) && subtle.ConstantTimeCompare([]byte(bearer(r)), want) != 1 {
			writeErr(w, http.StatusUnauthorized, "this API belongs to the Beacle app; AI agents connect over MCP (Settings, MCP)")
			return
		}
		next.ServeHTTP(w, r)
	})
}
