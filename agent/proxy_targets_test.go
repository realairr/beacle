package main

import (
	"beacle/shared"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyTargetPatch(t *testing.T) {
	for _, tc := range []struct {
		provider           shared.ProxyProviderKind
		src, before, after string
	}{
		{"haproxy", "backend api\n server s1 api:8080 check weight 5 # keep\n server s2 other:80 check\n", "api:8080", "new:80"},
		{"traefik", "http:\n  services:\n    api:\n      loadBalancer:\n        servers:\n          - url: 'https://api:8080' # keep\n", "https://api:8080", "http://new:80"},
		{"envoy", "static_resources:\n  clusters:\n  - name: api\n    load_assignment:\n      endpoints:\n      - lb_endpoints:\n        - endpoint:\n            address:\n              socket_address: { port_value: 8080, address: api } # keep\n", "api:8080", "new:80"},
	} {
		ts, err := parseTargets(tc.provider, tc.src)
		if err != nil || len(ts) == 0 || ts[0].value != tc.before {
			t.Fatalf("%s %v %v", tc.provider, ts, err)
		}
		want := strings.Replace(tc.src, tc.before, tc.after, 1)
		if tc.provider == "envoy" {
			want = strings.Replace(tc.src, "8080, address: api", "80, address: new", 1)
		}
		if got := ts[0].patch(tc.src, tc.after); got != want {
			t.Fatal(got)
		}
		for _, bad := range []string{"a:0", "a:65536", "http://a:0", "http://user:password@host", "a:80\nserver x bad:80"} {
			if validEndpoint(tc.provider, bad) {
				t.Fatal(bad)
			}
		}
	}
}
func TestProxyFileUpdate(t *testing.T) {
	a := &targetAdapter{provider: "traefik", dir: t.TempDir()}
	path := filepath.Join(a.dir, "dynamic.yaml")
	src := "http:\n  services:\n    app:\n      loadBalancer:\n        servers:\n          - url: http://old:8080 # keep\n"
	if err := os.WriteFile(path, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	st := a.State()
	if !a.Detect() || len(st.Sites) != 1 {
		t.Fatal(st)
	}
	req := shared.ProxySiteRequest{Upstream: "https://new:443"}
	if _, err := a.UpdateSite(st.Sites[0].ID, req); err != nil {
		t.Fatal(err)
	}
	if _, err := a.UpdateSite(st.Sites[0].ID, req); err == nil {
		t.Fatal("stale update accepted")
	}
	got, _ := os.ReadFile(path)
	if string(got) != strings.Replace(src, "http://old:8080", req.Upstream, 1) {
		t.Fatal(string(got))
	}
}
