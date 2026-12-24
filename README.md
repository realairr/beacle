<h1 align="center">Beacle</h1>
<p align="center">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-0078d6" alt="Platform: Windows, Linux, macOS">
  <img src="https://img.shields.io/badge/frontend-Flutter-02569B?logo=flutter&logoColor=white" alt="Frontend: Flutter">
  <img src="https://img.shields.io/badge/backend-Go-00ADD8?logo=go&logoColor=white" alt="Backend: Go">
  <img src="https://img.shields.io/badge/protocol-WebSocket-4285F4" alt="Protocol: WebSocket">
  <img src="https://img.shields.io/badge/networking-Tailscale-black?logo=tailscale&logoColor=white" alt="Networking: Tailscale">
  <img src="https://img.shields.io/badge/status-stable-brightgreen" alt="Status: stable">
  <img src="https://img.shields.io/github/license/realairr/beacle" alt="License">
</p>

<p align="center">
  <a href="https://github.com/realairr/beacle/actions/workflows/release.yml"><img src="https://github.com/realairr/beacle/actions/workflows/release.yml/badge.svg" alt="Release workflow"></a>
  <img src="https://img.shields.io/badge/builds-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white" alt="Builds: GitHub Actions">
  <img src="https://img.shields.io/badge/provenance-attested-2ea44f?logo=github&logoColor=white" alt="Provenance: attested">
  <img src="https://img.shields.io/github/v/release/realairr/beacle" alt="Latest release">
  <img src="https://img.shields.io/github/downloads/realairr/beacle/total" alt="Total downloads">
</p>

<p align="center">
  <img src="https://img.shields.io/github/stars/realairr/beacle?style=social" alt="GitHub stars">
  <img src="https://img.shields.io/github/forks/realairr/beacle?style=social" alt="GitHub forks">
  <img src="https://img.shields.io/github/issues/realairr/beacle" alt="Open issues">
  <img src="https://img.shields.io/github/issues-pr/realairr/beacle" alt="Open PRs">
  <img src="https://img.shields.io/github/last-commit/realairr/beacle" alt="Last commit">
  <img src="https://img.shields.io/github/commit-activity/m/realairr/beacle" alt="Commit activity">
</p>

<p align="center">
  <img src="https://img.shields.io/github/repo-size/realairr/beacle" alt="Repo size">
  <img src="https://img.shields.io/github/languages/top/realairr/beacle" alt="Top language">
</p>

A desktop panel for managing your VPS fleet, so you don't have to juggle SSH sessions across ten terminals anymore. Monitoring, Docker, systemd, reverse proxy, and a map of your infrastructure — all in one app.

**Website:** [beacle.realairr.cc](https://beacle.realairr.cc/) (landing page and live demo).

**Status: stable** — [2.2.10](https://github.com/realairr/beacle/releases/tag/2.2.10) is out, with builds for Windows, Linux and macOS.

---

## Screenshots

*Screenshots use example data. Regenerate them with `BEACLE_SCREENSHOTS=<dir> APPDATA=<empty dir> flutter test integration_test/screenshots_test.dart -d windows` (from `app/`).*

### Overview — is everything working?

Fleet totals up top, anything that needs attention right below, then a card per VPS.

![Overview](docs/screenshots/overview.png)

Scroll down for recent agent activity and 24h fleet-wide CPU / RAM / network charts.

![Overview — activity and global charts](docs/screenshots/overview-activity.png)

### Servers — exact host statistics

CPU per core, memory split into apps vs cache, disks, network interfaces, uptime and system info.

![Servers](docs/screenshots/servers.png)

History goes back 7 days. Grey means Beacle was closed and nothing was recorded — red is the server itself having gone away. Drag to scroll back in time, Ctrl+scroll to zoom, click a spike to see what was running.

![Servers — history](docs/screenshots/servers-history.png)

### Docker

Every container across the fleet in one list — logs, exec, stats, restart, stop, remove. Images, volumes, networks and compose are one tab away.

![Docker](docs/screenshots/docker.png)

| Images | Compose |
|---|---|
| ![Docker — images](docs/screenshots/docker-images.png) | ![Docker — compose](docs/screenshots/docker-compose.png) |

### Services

systemd units, processes, screen and nohup sessions side by side, sortable by CPU or memory.

![Services](docs/screenshots/services.png)

Processes you can kill, cron jobs and systemd timers — each one tab over.

| Processes | Cron |
|---|---|
| ![Services — processes](docs/screenshots/services-processes.png) | ![Services — cron](docs/screenshots/services-cron.png) |

### Databases

PostgreSQL, MariaDB and MySQL on every server, also in containers: databases, users and who may do what. Back up to any disk or to another server, and restore over the original or next to it. The current state is saved first, so a restore can be undone.

![Databases](docs/screenshots/databases.png)

| Backups | Restore |
|---|---|
| ![Databases — backups](docs/screenshots/databases-backups.png) | ![Databases — restore](docs/screenshots/databases-restore.png) |

### Network

Traffic, open connections, DNS and routes, every listening port with who can reach it and why, and the firewall. On Oracle Cloud, Google Cloud and AWS it reminds you that a port also has to be opened in the provider's console.

![Network](docs/screenshots/network.png)

| Ports | Connections | Firewall |
|---|---|---|
| ![Network — ports](docs/screenshots/network-ports.png) | ![Network — connections](docs/screenshots/network-connections.png) | ![Network — firewall](docs/screenshots/network-firewall.png) |

### Security

Who signed in over SSH and who tried, Fail2Ban bans and rules, users and their SSH keys. Beacle will not take away the last way in for an administrator.

![Security](docs/screenshots/security.png)

| Bans | Users |
|---|---|
| ![Security — bans](docs/screenshots/security-bans.png) | ![Security — users](docs/screenshots/security-users.png) |

### Proxy

Caddy sites with their upstreams and TLS state, edited from the GUI instead of by hand. A certificate close to expiry is flagged. The port checker tells you whether anything is actually listening.

![Proxy](docs/screenshots/proxy.png)

### Map

Where your servers physically are, grouped by continent.

![Map](docs/screenshots/map.png)

### Alerts

Thresholds breached, with hysteresis so a flapping disk doesn't spam you. Mute, resolve, or jump straight to the VPS.

![Alerts](docs/screenshots/alerts.png)

### SSH

A shell on any server through the agent — no keys or open port 22 — plus saved hosts for machines without one. Snippets keep the commands you type often, and run one on several servers at once.

![SSH](docs/screenshots/ssh.png)

### Files

Browse, edit, upload and rename files on a server, with the folder tree on the left.

![Files](docs/screenshots/files.png)

### Settings

Theme, language, startup and tray behaviour — plus app and agent updates, backend status, notifications, WireGuard and plugins on the other tabs.

![Settings](docs/screenshots/settings.png)

| Updates | Status |
|---|---|
| ![Settings — updates](docs/screenshots/settings-updates.png) | ![Settings — status](docs/screenshots/settings-status.png) |

| Notifications | WireGuard | Plugins |
|---|---|---|
| ![Settings — notifications](docs/screenshots/settings-notifications.png) | ![Settings — WireGuard](docs/screenshots/settings-wireguard.png) | ![Settings — plugins](docs/screenshots/settings-plugins.png) |

### AI agents (MCP)

Claude Code and other MCP clients can work on your servers through the panel instead of SSH. Each server is off, read only, full, or limited to the tools you pick, and every change is in the history under the agent's name.

![Settings — MCP](docs/screenshots/settings-mcp.png)

---

## What it actually does

Beacle is three components talking to each other over Tailscale:

- **Flutter app (Windows / Linux / macOS)** — the panel you run on your PC
- **Go backend** — runs locally alongside the app (embedded in `beacle.exe`), talks to agents over WebSocket
- **Go agent** — sits on each of your VPS instances (Linux, amd64 or arm64), collects metrics, manages Docker/systemd/proxy

All traffic goes over Tailscale, outbound-only, so you don't need to open any ports or worry about CGNAT. The agent connects to the backend, not the other way around.

### What's in the panel

- **Overview** — the whole fleet at a glance, plus whatever needs attention
- **Servers** — CPU per core, memory, disks, network per VPS, live, with 7 days of recorded history you can scroll back through
- **Docker** — containers, images, volumes, networks, compose; logs and exec included
- **Databases** — PostgreSQL, MariaDB and MySQL: users and access, backups, restore
- **Services** — systemd units, processes, screen and nohup sessions in one sortable list
- **Network** — traffic, ports and who can reach them, connections, DNS, firewall
- **Security** — SSH logins, Fail2Ban, users and SSH keys
- **Proxy** — GUI for Caddy or Nginx Proxy Manager, no manual config editing, with a port checker
- **Map** — where your servers physically are
- **Alerts** — thresholds breached (CPU, RAM, disk, server offline), with hysteresis so it doesn't spam every 5 seconds
- **Settings** — theme (dark, light or system), language, startup and tray behaviour, agent updates, backend status, access for AI agents (MCP)
- **Search** — Ctrl+K (⌘K on macOS) or the field in the top bar finds any server, container, service, screen session, proxy site or page and takes you there

---

## Getting it running

You'll need Tailscale installed on your PC and on every VPS you want to connect. Beacle doesn't manage the VPN itself, it just rides on top of it.

1. Grab your platform's build from the [latest GitHub Release](https://github.com/realairr/beacle/releases/latest) — every binary there is **built by GitHub Actions from this repo**, never uploaded by hand (check the green Actions badge and `gh attestation verify`)

   | Platform | File |
   |---|---|
   | Windows | `beacle-setup-*.exe` (installer) or `beacle-windows-x64.zip` (portable) |
   | Linux | `beacle-linux-x64.tar.gz` |
   | macOS | `beacle-macos.zip` — unsigned, so first launch needs a right-click → Open |

2. On first launch you'll go through a short setup wizard
3. Add your VPS instances from the Tailscale device list
4. On each VPS, run the one-liner the panel gives you

That's it — the agent registers itself and the panel starts getting data. Agents are Linux only, amd64 or arm64, picked automatically by the installer.

### IPv6-only VPS (no `curl` to GitHub)

Some providers (for example **GCE IPv6-only**) have no working path to `github.com` — GitHub has no AAAA record and there may be no NAT64. The panel one-liner will time out on `curl -fsSL …/install_agent.sh`.

Use a machine with IPv4 (your PC is fine):

1. Download `beacle-agent-amd64` or `beacle-agent-arm64` from [Latest](https://github.com/realairr/beacle/releases/latest/download/).
2. Copy to the VPS over Tailscale, e.g. `scp beacle-agent-amd64 user@100.x.x.x:/tmp/`
3. On the VPS: install under `/opt/beacle-agent`, write `config.json` with your panel `backend_url` (same URL the one-liner would take), register `beacle-agent.service` — or run the install script from `/tmp` after copying `install_agent.sh` the same way (the script only needs the binary URLs reachable from **your** PC, not from the VPS).

**Map / geo:** agents report public egress via `api.ipify.org` (IPv4) and `api6.ipify.org` (IPv6). An IPv6-only box therefore still gets a world-map pin after it registers. If geo lookup fails, edit the server and set latitude/longitude manually (pins are not moved again while manual placement is on).

Metered egress: with the panel closed, agents stay in **eco** mode. Most egress is WebSocket JSON (not the old unused report timer). In `config.json`, raise `"report_interval_seconds"` (e.g. `30`) to slow metrics in eco/sleep; unchanged docker/ports/systemd snapshots are skipped when state has not changed.

### Verify a download (optional)

```bash
# Checksums shipped with every release
sha256sum -c SHA256SUMS.txt

# Prove the file was built by this repository's Release workflow
gh attestation verify ./beacle-setup-2.2.10.exe --repo realairr/beacle
```

### Cut a release (maintainers)

```bash
# Use the new version you intend to release, e.g. 2.2.8.
git tag 2.2.8
git push origin 2.2.8
# or: Actions → Release → run workflow → tag 2.2.8

# A build to try out first: "test" in the tag makes it a pre-release that no
# one gets automatically. Install it by hand; Settings → Updates lists its
# agent as TEST BUILD for one server.
git tag 2.0.1-test1
git push origin 2.0.1-test1
```

Do **not** upload app or agent binaries by hand. The workflow builds them on `windows-latest`, `ubuntu-latest` and `macos-latest`, attaches SLSA provenance attestations, and publishes the GitHub Release.

---

## Roadmap

### Shipped

- [x] Single WebSocket tunnel agent ↔ backend (register, snapshots, commands, power modes)
- [x] Backend embedded in the app's lifecycle
- [x] Tailscale `serve` + Windows firewall helpers
- [x] Agent deploy and updates straight from GitHub Releases, per architecture
- [x] The full UI — Overview, Servers, Docker, Services, Proxy, Map, Alerts, Settings
- [x] Onboarding and a VPS install one-liner
- [x] Adaptive refresh (active / eco / sleep) without dropping the WebSocket
- [x] Recorded history with pannable charts; agents buffer samples while the panel is away
- [x] Windows installer, Linux tarball, macOS bundle — all built and attested by CI

### Next

- [x] Light theme — 2.1: Dark, Light (soft grey, not white) or follow the OS
- [x] Translations — 2.1: the whole panel in English, Polish, German, Spanish, French, Italian, Portuguese and Simplified Chinese
- [x] Search — 2.1: Ctrl+K (⌘K) finds servers, containers, services, sites and pages
- [ ] Signed and notarised macOS builds (right-click → Open until then)

### v2.0 — platform

- **Plugin system** — ships in 2.2: Lua plugins add metrics, alerts, tabs and
  server cards without forking core, installed from Settings with one click
  ([how to write one](docs/plugins/README.md))
- **Architecture refresh** — cleaner separation for long-term maintenance
- **No Tailscale requirement** — WireGuard transport ships in 2.0
- **SSH terminal and file explorer** — ship in 2.0, through the agent (no SSH
  keys, no open port 22); each opens fullscreen, in a split view or in its
  own window
- UI refresh and improved navigation
- Performance and UX improvements across the board

---

## Stack

Dart (Flutter) · Go · WebSocket · Tailscale

## Contributing

Issues and pull requests are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Beacle 2.0 and later is licensed under the
[GNU General Public License v3.0](LICENSE). Releases before 2.0 stay under
the MIT License. Copies of 2.0.0–2.0.5 already obtained under the MIT
License, which those releases shipped with, keep the rights it granted.

The alert sounds in `app/assets/sounds/` are synthetic tones generated for
Beacle. The world maps come from Natural Earth (public domain).
