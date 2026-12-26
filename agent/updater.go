package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"beacle/shared"
)

// Updater implements agent self-update with rollback. Binaries come from the
// public GitHub release (agentbeta). Config is never touched.
type Updater struct {
	cfg *Config
}

func NewUpdater(cfg *Config) *Updater { return &Updater{cfg: cfg} }

func (u *Updater) binPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

func (u *Updater) versionsDir(bin string) string {
	dir := filepath.Join(filepath.Dir(bin), "versions")
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

func (u *Updater) prevPath(bin string) string {
	return filepath.Join(u.versionsDir(bin), "beacle-agent.prev")
}

func (u *Updater) stampPath(bin string) string {
	return filepath.Join(u.versionsDir(bin), "github.stamp")
}

// releaseDigest asks GitHub for the sha256 of this arch's binary in a release.
func releaseDigest(api string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, api, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "beacle-agent/"+AgentVersion)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("github release HTTP %d", resp.StatusCode)
	}
	var rel struct {
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return "", err
	}
	for _, a := range rel.Assets {
		if a.Name == shared.AgentGitHubAssetName(runtime.GOARCH) && a.Digest != "" {
			return a.Digest, nil
		}
	}
	return "", fmt.Errorf("the release lists no digest for this binary")
}

// fetchVerified saves src to dst only if it has the wanted "sha256:..." digest.
func fetchVerified(client *http.Client, src, dst, digest string) (int64, error) {
	resp, err := client.Get(src)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return 0, err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(resp.Body, 200<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && !strings.EqualFold(digest, "sha256:"+hex.EncodeToString(sum.Sum(nil))) {
		err = fmt.Errorf("checksum does not match the GitHub release")
	}
	return n, err
}

// Update downloads the binary and restarts. Config is never touched.
// Sources, in order: GitHub directly, then the panel backend proxying the
// same GitHub asset (the only path that works on IPv6-only hosts —
// github.com has no AAAA record, so their SYN to GitHub's IPv4 hangs).
func (u *Updater) Update(tag string, sent map[string]string) (string, error) {
	if tag != "" && !shared.ValidReleaseTag(tag) {
		return "", fmt.Errorf("not a release tag: %q", tag)
	}
	bin, err := u.binPath()
	if err != nil {
		return "", err
	}

	// GitHub's own answer first. A host that cannot reach the API (IPv6 only)
	// takes what the backend sent with the command, not what the download says.
	api := shared.AgentGitHubReleaseAPI()
	if tag != "" {
		api = shared.AgentGitHubReleaseAPITag(tag)
	}
	digest, err := releaseDigest(api)
	if err != nil {
		if digest = sent[shared.AgentGitHubAssetName(runtime.GOARCH)]; digest == "" {
			return "", fmt.Errorf("cannot verify the download, nothing was changed: %w", err)
		}
	}

	tmp := bin + ".new"
	n, usedURL, err := u.downloadBinary(tag, tmp, digest)
	if err != nil {
		return "", err
	}

	if err := copyFile(bin, u.prevPath(bin)); err != nil {
		return "", fmt.Errorf("backup current binary: %w", err)
	}
	if err := os.Rename(tmp, bin); err != nil {
		return "", fmt.Errorf("swap binary: %w", err)
	}
	u.restartSoon(bin)
	return fmt.Sprintf("downloaded %s (%.1f MB) from %s, restarting",
		shared.AgentGitHubAssetName(runtime.GOARCH),
		float64(n)/(1024*1024), usedURL), nil
}

// proxyDownloadURL is the panel backend streaming the GitHub asset.
func proxyDownloadURL(base, tag string) string {
	src := strings.TrimRight(base, "/") + "/download/agent?proxy=1&arch=" + url.QueryEscape(runtime.GOARCH)
	if tag != "" {
		src += "&tag=" + url.QueryEscape(tag)
	}
	return src
}

func (u *Updater) downloadBinary(tag, tmp, digest string) (int64, string, error) {
	// Short dial/header timeouts matter as much as the overall one: on an
	// IPv6-only host the direct attempt must fail in seconds so the panel
	// fallback can engage, instead of hanging minutes in SYN-SENT. The
	// 4-minute overall cap still covers slow-but-working links.
	client := &http.Client{
		Timeout: 4 * time.Minute,
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
		// GitHub serves the asset from a redirect; without following it we
		// would save the redirect body as the "binary".
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	sources := []string{u.downloadURL(tag)}
	if u.cfg != nil {
		if u.cfg.BackendURL != "" {
			sources = append(sources, proxyDownloadURL(u.cfg.BackendURL, tag))
		}
		if u.cfg.FallbackBackendURL != "" && u.cfg.FallbackBackendURL != u.cfg.BackendURL {
			sources = append(sources, proxyDownloadURL(u.cfg.FallbackBackendURL, tag))
		}
	}

	var errs []string
	for _, src := range sources {
		n, err := fetchVerified(client, src, tmp, digest)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", src, err))
			continue
		}
		return n, src, nil
	}
	_ = os.Remove(tmp)
	return 0, "", fmt.Errorf("download failed from all sources: %s", strings.Join(errs, "; "))
}

// downloadURL is the primary source for Update: GitHub directly.
//
// It used to go exclusively through the panel backend's /download/agent
// redirect, on the reasoning that the release tag then lived in one place
// instead of being frozen into every agent build. In practice that made
// every update depend on the desktop being reachable over the tailnet at
// the moment the button was pressed, and a panel that had moved, slept or
// changed address turned a working GitHub release into an update that
// simply would not run. So GitHub is tried first — reachable from most VPS
// whether or not the laptop is. But an IPv6-only VPS can never reach
// GitHub at all (github.com has no AAAA record), so downloadBinary falls
// back to the backend proxy stream when the direct attempt fails.
// A non-empty tag pins a specific release chosen in the Settings version
// picker.
func (u *Updater) downloadURL(tag string) string {
	if tag != "" {
		return shared.AgentGitHubBinaryURLTag(tag, runtime.GOARCH)
	}
	return shared.AgentGitHubBinaryURL(runtime.GOARCH)
}

// Rollback restores the previous binary and restarts.
func (u *Updater) Rollback() (string, error) {
	bin, err := u.binPath()
	if err != nil {
		return "", err
	}
	prev := u.prevPath(bin)
	if _, err := os.Stat(prev); err != nil {
		return "", fmt.Errorf("no previous version available")
	}
	if err := copyFile(prev, bin+".new"); err != nil {
		return "", err
	}
	_ = os.Chmod(bin+".new", 0o755)
	if err := os.Rename(bin+".new", bin); err != nil {
		return "", err
	}
	_ = os.Remove(u.stampPath(bin))
	u.restartSoon(bin)
	return "rolled back to previous version, restarting", nil
}

func (u *Updater) restartSoon(bin string) {
	go func() {
		time.Sleep(500 * time.Millisecond)
		if runtime.GOOS == "linux" {
			if err := exec.Command("systemctl", "restart", "beacle-agent").Start(); err == nil {
				return
			}
			// OpenRC (Alpine has no systemctl): rc-service restart stops
			// this process and starts the binary just swapped in. Exit
			// promptly so its stop phase is not waiting on a zombie.
			if err := startDetached("rc-service", "beacle-agent", "restart"); err == nil {
				time.Sleep(200 * time.Millisecond)
				os.Exit(0)
			}
			// No init glue at all (manual run): replace our own image with
			// the new binary in-place, same PID, no orphan overlap.
			if err := reexec(bin); err == nil {
				return
			}
		}
		os.Exit(0)
	}()
}

// AUTOMATIC UPDATES — parked until the update flow is designed properly.
//
// This ran unconditionally every six hours and was the reason the whole stamp
// mechanism existed: something had to stop the timer re-downloading the same
// asset forever. With the manual button now doing exactly what it says, none
// of that has a reason to exist yet, and an agent that replaces its own binary
// on a timer nobody asked for is a liability, not a feature.
//
// When this comes back it belongs behind the opt-in setting sketched in
// app/lib/update/app_updater.dart, off by default, and it will need its own
// way of deciding what "newer" means — the rolling agentbeta tag cannot answer
// that, which is what broke the button in the first place.
//
// func (u *Updater) AutoUpdateLoop() {
// 	for range time.Tick(6 * time.Hour) {
// 		bin, err := u.binPath()
// 		if err != nil {
// 			continue
// 		}
// 		stamp, err := u.remoteStamp()
// 		if err != nil || stamp == "" {
// 			continue
// 		}
// 		if prev, err := os.ReadFile(u.stampPath(bin)); err == nil && strings.TrimSpace(string(prev)) == stamp {
// 			continue
// 		}
// 		if _, err := u.Update(); err == nil {
// 			return
// 		}
// 	}
// }

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}
