package main

import (
	"fmt"
	"net/http"
	"strings"

	"beacle/shared"
)

// vpsInstallCommand is the Tailscale one-liner. WireGuard installs use
// wireGuardInstallCommand (the same GitHub script with --wg <token>).
func vpsInstallCommand(backendURL string) string {
	return fmt.Sprintf("curl -fsSL %s | sudo bash -s -- %s", shared.AgentGitHubInstallURL(), backendURL)
}

// installScript keeps GET /install as a fallback mirror of dist/agent/install_agent.sh
// (Tailscale and --wg). The panel's primary install URLs still point at GitHub;
// this path is for when Latest is unreachable or someone curls the local panel.
func installScript(backendURL string) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
exec bash -s -- %s <<'INNER'
%s
INNER
`, bashQuote(backendURL), installScriptBody())
}

func installScriptWG(join string) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
exec bash -s -- --wg %s <<'INNER'
%s
INNER
`, bashQuote(join), installScriptBody())
}

// bashQuote makes a value one word bash takes as it is. Go's %q is not that:
// "$(...)" inside double quotes still runs, and ?wg= comes from the address.
func bashQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func installScriptBody() string {
	amd := shared.AgentGitHubLatestBinaryURL("amd64")
	arm := shared.AgentGitHubLatestBinaryURL("arm64")
	// Keep in sync with dist/agent/install_agent.sh — same modes, port check,
	// firewall allow and GOMEMLIMIT unit. AMD/ARM URLs are baked in so the
	// mirror still works if GitHub Latest redirects change.
	return fmt.Sprintf(`AMD_URL=%q
ARM_URL=%q
MODE=tailscale
JOIN=""
BACKEND_URL=""
if [ "${1:-}" = "--wg" ]; then
  MODE=wireguard
  JOIN="${2:-}"
  if [ -z "$JOIN" ]; then
    echo "beacle: --wg needs the join token from the panel" >&2
    exit 1
  fi
else
  BACKEND_URL="${1:-${BEACLE_BACKEND_URL:-}}"
fi
INSTALL_DIR=/opt/beacle-agent
CONFIG="$INSTALL_DIR/config.json"
BIN="$INSTALL_DIR/beacle-agent"

# Init system. Many Linuxes have no systemd at all (Alpine/OpenRC,
# Artix, Void/runit, containers, minimal images) — the agent binary is
# static and runs anywhere, only service registration differs:
#   systemd  unit in /etc/systemd/system (only when systemd is PID 1)
#   openrc   /etc/init.d/beacle-agent, supervise-daemon respawns it
#   runit    /etc/sv/beacle-agent linked into the runsvdir service dir
#   none     detached start, no auto-restart, does not survive reboot
# BEACLE_INIT=systemd|openrc|runit|none forces the choice (support/debug).
INIT=none
if [ -n "${BEACLE_INIT:-}" ]; then
  INIT="$BEACLE_INIT"
elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  INIT=systemd
elif command -v rc-service >/dev/null 2>&1; then
  INIT=openrc
elif command -v runsvdir >/dev/null 2>&1 || command -v sv >/dev/null 2>&1; then
  INIT=runit
fi
PIDFILE="$INSTALL_DIR/agent.pid"
start_detached() {
  if command -v setsid >/dev/null 2>&1; then
    GOMEMLIMIT=32MiB GOGC=50 setsid "$BIN" -config "$CONFIG" >>/var/log/beacle-agent.log 2>&1 </dev/null &
  else
    GOMEMLIMIT=32MiB GOGC=50 nohup "$BIN" -config "$CONFIG" >>/var/log/beacle-agent.log 2>&1 </dev/null &
  fi
  echo $! > "$PIDFILE"
}
svc_stop() {
  case "$INIT" in
    openrc) rc-service beacle-agent stop 2>/dev/null || true ;;
    runit) sv stop beacle-agent 2>/dev/null || true ;;
    systemd) systemctl stop beacle-agent 2>/dev/null || true ;;
    *) [ -f "$PIDFILE" ] && kill "$(cat "$PIDFILE")" 2>/dev/null || true ;;
  esac
}
svc_start() {
  case "$INIT" in
    openrc) rc-service beacle-agent start 2>/dev/null || true ;;
    runit) sv start beacle-agent 2>/dev/null || true ;;
    systemd) systemctl start beacle-agent 2>/dev/null || true ;;
    *) start_detached ;;
  esac
}

if [ "$MODE" = tailscale ] && [ -z "$BACKEND_URL" ]; then
  echo "beacle: pass backend URL: curl -fsSL .../install | sudo bash -s -- http://100.x.x.x:9930" >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "beacle: run as root (sudo)" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  aarch64|arm64) AGENT_BIN="$ARM_URL" ;;
  *) AGENT_BIN="$AMD_URL" ;;
esac

echo "[beacle] installing to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR/versions"
chmod 700 "$INSTALL_DIR"

echo "[beacle] downloading agent ($ARCH)"
curl -fsSL "$AGENT_BIN" -o "$INSTALL_DIR/beacle-agent.new"
chmod +x "$INSTALL_DIR/beacle-agent.new"
if [ -f "$BIN" ]; then
  cp -f "$BIN" "$INSTALL_DIR/versions/beacle-agent.prev"
fi
mv -f "$INSTALL_DIR/beacle-agent.new" "$BIN"
rm -f "$INSTALL_DIR/versions/github.stamp"

if [ "$MODE" = wireguard ]; then
  svc_stop
  if ! WG_PORT="$("$BIN" -config "$CONFIG" -join "$JOIN")"; then
    echo "beacle: could not apply the join token (copy the whole command again from Beacle)" >&2
    svc_start
    exit 1
  fi
  if command -v ss >/dev/null 2>&1 && ss -uln | awk '{print $4}' | grep -Eq "[:.]$WG_PORT\$"; then
    echo "beacle: UDP port $WG_PORT is already in use:" >&2
    ss -ulnp 2>/dev/null | grep -E "[:.]$WG_PORT[[:space:]]" >&2 || true
    echo "beacle: free it, or add the server again in Beacle with another port" >&2
    exit 1
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    echo "[beacle] ufw: allowing $WG_PORT/udp"
    ufw allow "$WG_PORT/udp" comment "beacle wireguard" >/dev/null
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    echo "[beacle] firewalld: allowing $WG_PORT/udp"
    firewall-cmd --quiet --permanent --add-port="$WG_PORT/udp"
    firewall-cmd --quiet --reload
  fi
  AFTER="network-online.target"
else
  if [ ! -f "$CONFIG" ]; then
    cat > "$CONFIG" <<EOF
{
  "backend_url": "$BACKEND_URL",
  "report_interval_seconds": 10
}
EOF
    chmod 600 "$CONFIG"
  else
    echo "[beacle] updating backend_url in existing config"
    if command -v python3 >/dev/null 2>&1; then
      BACKEND_URL="$BACKEND_URL" CONFIG="$CONFIG" python3 - <<'PY'
import json, os
path = os.environ["CONFIG"]
url = os.environ["BACKEND_URL"]
with open(path) as f:
    cfg = json.load(f)
cfg["backend_url"] = url
for k in ("transport", "wireguard", "fallback_backend_url", "fallback_until"):
    cfg.pop(k, None)
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PY
    elif command -v jq >/dev/null 2>&1; then
      tmp="$(mktemp)"
      jq --arg url "$BACKEND_URL" '.backend_url = $url | del(.transport, .wireguard, .fallback_backend_url, .fallback_until)' "$CONFIG" > "$tmp"
      cat "$tmp" > "$CONFIG"
      rm -f "$tmp"
    else
      echo "beacle: cannot safely update existing config (python3 or jq required)" >&2
      echo "beacle: install python3, or remove $CONFIG and run this installer again" >&2
      exit 1
    fi
    chmod 600 "$CONFIG"
  fi
  if ! grep -Fq "\"backend_url\": \"$BACKEND_URL\"" "$CONFIG"; then
    echo "beacle: backend_url verification failed; refusing to start with stale config" >&2
    exit 1
  fi
  AFTER="network-online.target tailscaled.service"
fi

if [ "$INIT" = openrc ]; then
  cat > /etc/init.d/beacle-agent <<'EOF'
#!/sbin/openrc-run
# Beacle VPS Agent — installed by install_agent.sh on Alpine/OpenRC.
name="Beacle VPS Agent"
description="Beacle VPS Agent"
supervisor="supervise-daemon"
command="/opt/beacle-agent/beacle-agent"
command_args="-config /opt/beacle-agent/config.json"
command_background=yes
pidfile="/run/$RC_SVCNAME.pid"
output_log="/var/log/beacle-agent.log"
error_log="/var/log/beacle-agent.log"

depend() {
    need net
    use tailscaled
}

start_pre() {
    export GOMEMLIMIT=32MiB
    export GOGC=50
}
EOF
  chmod +x /etc/init.d/beacle-agent
  rc-update add beacle-agent default
  rc-service beacle-agent restart
elif [ "$INIT" = runit ]; then
  mkdir -p /etc/sv/beacle-agent/log
  cat > /etc/sv/beacle-agent/run <<'EOF'
#!/bin/sh
exec env GOMEMLIMIT=32MiB GOGC=50 /opt/beacle-agent/beacle-agent -config /opt/beacle-agent/config.json
EOF
  cat > /etc/sv/beacle-agent/log/run <<'EOF'
#!/bin/sh
exec svlogd -tt /var/log/beacle-agent
EOF
  chmod +x /etc/sv/beacle-agent/run /etc/sv/beacle-agent/log/run
  linked=""
  for d in /run/runsvdir/default /var/service /etc/service /run/runsvdir/runsvdir.default; do
    if [ -d "$d" ]; then ln -sfn /etc/sv/beacle-agent "$d/beacle-agent"; linked="$d"; break; fi
  done
  if [ -n "$linked" ]; then
    sv restart beacle-agent 2>/dev/null || sv start beacle-agent 2>/dev/null || true
  else
    echo "[beacle] runit found but no service dir (/run/runsvdir/default, /var/service, /etc/service) — starting detached" >&2
    start_detached
  fi
elif [ "$INIT" = none ]; then
  echo "[beacle] no systemd/OpenRC/runit detected — starting detached: no auto-restart, does not survive reboot" >&2
  echo "[beacle] for a supervised agent install systemd, OpenRC or runit, then re-run this installer" >&2
  start_detached
else
cat > /etc/systemd/system/beacle-agent.service <<EOF
[Unit]
Description=Beacle VPS Agent
After=$AFTER
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/opt/beacle-agent/beacle-agent -config /opt/beacle-agent/config.json
Environment=GOMEMLIMIT=32MiB
Environment=GOGC=50
Restart=always
RestartSec=3
User=root

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable beacle-agent
systemctl restart beacle-agent
fi

if [ "$MODE" = wireguard ]; then
  echo "[beacle] agent running — waiting for the panel on udp/$WG_PORT"
  echo "[beacle] the agent opens udp/$WG_PORT in this server's firewall (ufw, firewalld or iptables)"
  echo "[beacle] a provider firewall outside the server still needs it by hand:"
  echo "[beacle]   Oracle Cloud: VCN security list, AWS: security group, Hetzner: Cloud Firewall"
else
  echo "[beacle] agent running — configured backend $BACKEND_URL"
fi
`, amd, arm)
}

// handleInstallScript serves the mirrored installer. Default = Tailscale with
// the panel's backend URL baked as $1. ?wg=<join> = WireGuard mode.
func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript")
	if join := strings.TrimSpace(r.URL.Query().Get("wg")); join != "" {
		_, _ = w.Write([]byte(installScriptWG(join)))
		return
	}
	_, _ = w.Write([]byte(installScript(s.backendURL())))
}
