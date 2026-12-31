package shared

import (
	"fmt"
	"regexp"
	"strings"
)

// GitHub release that distributes VPS agent binaries (public repo).
const (
	AgentGitHubOwner = "realairr"
	AgentGitHubRepo  = "beacle"
	AgentReleaseTag  = "agentbeta"
)

var releaseTag = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)

// ValidReleaseTag keeps a tag from leading a download URL out of this
// repository's releases.
func ValidReleaseTag(tag string) bool {
	return releaseTag.MatchString(tag) && !strings.Contains(tag, "..")
}

// AgentGitHubAssetName returns the release asset for a Go GOARCH value.
func AgentGitHubAssetName(goarch string) string {
	switch goarch {
	case "arm64", "arm":
		return "beacle-agent-arm64"
	default:
		return "beacle-agent-amd64"
	}
}

// AgentGitHubBinaryURL is the direct download URL for the agent binary.
func AgentGitHubBinaryURL(goarch string) string {
	return AgentGitHubLatestBinaryURL(goarch)
}

// AgentGitHubBinaryURLTag points at the binary inside a specific release tag,
// for the version picker in Settings (installing a chosen release, not just
// the rolling default).
func AgentGitHubBinaryURLTag(tag, goarch string) string {
	// An invalid tag yields no URL, so no caller can fetch from outside the
	// release path (audit shared L1).
	if !ValidReleaseTag(tag) {
		return ""
	}
	return fmt.Sprintf(
		"https://github.com/%s/%s/releases/download/%s/%s",
		AgentGitHubOwner, AgentGitHubRepo, tag, AgentGitHubAssetName(goarch),
	)
}

// AgentGitHubLatestBinaryURL points at the binary on GitHub's Latest release
// (same place install_agent.sh pulls from).
func AgentGitHubLatestBinaryURL(goarch string) string {
	return fmt.Sprintf(
		"https://github.com/%s/%s/releases/latest/download/%s",
		AgentGitHubOwner, AgentGitHubRepo, AgentGitHubAssetName(goarch),
	)
}

// AgentGitHubInstallURL is the VPS one-liner script on the Latest release.
// /releases/latest/download/ follows GitHub's current non-prerelease Latest
// and keeps Add-VPS copy-paste current without baking a tag into every build.
func AgentGitHubInstallURL() string {
	return fmt.Sprintf(
		"https://github.com/%s/%s/releases/latest/download/install_agent.sh",
		AgentGitHubOwner, AgentGitHubRepo,
	)
}

// AgentGitHubReleaseAPI is the metadata for the release agents update to.
//
// GitHub's Latest, not a pinned tag. It used to point at tags/agentbeta, which
// meant a freshly installed VPS pulled its agent from Latest while the Update
// button pulled from a two-month-old pre-release — pressing Update downgraded
// the agent that had just been installed. One release is the source of truth
// for both paths now.
func AgentGitHubReleaseAPI() string {
	return fmt.Sprintf(
		"https://api.github.com/repos/%s/%s/releases/latest",
		AgentGitHubOwner, AgentGitHubRepo,
	)
}

// AgentGitHubReleaseAPITag is the metadata for one specific release, for the
// version picker in Settings.
func AgentGitHubReleaseAPITag(tag string) string {
	if !ValidReleaseTag(tag) {
		return ""
	}
	return fmt.Sprintf(
		"https://api.github.com/repos/%s/%s/releases/tags/%s",
		AgentGitHubOwner, AgentGitHubRepo, tag,
	)
}
