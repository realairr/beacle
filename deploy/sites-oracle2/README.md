# Static sites on oracle2 (`realairr.cc`)

Host marketing / demo pages on **oracle2** (public IPv4 **`152.70.4.153`**, Tailscale
`100.86.238.117` / hostname `2rd`). **Beacle** lives at **https://beacle.realairr.cc/**.

GitHub Pages (`realairr.github.io/beacle`) is deprecated: the `gh-pages` branch
only redirects to `beacle.realairr.cc`.

## One-time on oracle2 (Ubuntu)

```bash
sudo apt update
sudo apt install -y caddy
sudo mkdir -p /var/www/beacle
sudo chown -R caddy:caddy /var/www
```

Copy `Caddyfile` from this folder to `/etc/caddy/Caddyfile` (merge extra
`*.realairr.cc` blocks if you already run Caddy).

**Port 443:** Tailscale Serve already listens on `:443` on oracle2, so this
Caddyfile serves **HTTP on :80 only**. With **Cloudflare proxied**, set SSL/TLS
to **Flexible** (HTTPS for visitors, HTTP to origin). **Full** without Caddy on
443 gives Cloudflare **521**.

Then:

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
sudo systemctl reload caddy
```

**Oracle Cloud:** allow inbound TCP **80** and **443** on the instance VNIC /
security list. **Local firewall:** `ufw allow 80,443/tcp` if ufw is on.

**DNS:** `A` record `beacle.realairr.cc` → **`152.70.4.153`** (and `AAAA` if you
use IPv6 on that VM).

## Publish Beacle site files

From a machine with the repo and SSH to oracle2 (`ubuntu@…` or Tailscale
`100.86.238.117`):

```bash
# Git Bash / WSL / Linux — from beacle repo root
./deploy/sites-oracle2/sync-beacle-site.sh oracle2
```

Syncs `site/index.html`, `site/favicon.ico`, `site/demo-poster.png`, and
`site/demo/` to `/var/www/beacle/` on the server (`rsync --delete` on `demo/`).

After changing the Flutter demo, rebuild per `site/README.md`, then sync again.

## GitHub Pages redirect

From repo root (Windows):

```powershell
./site/publish-gh-pages-redirect.ps1
```

Replaces the `gh-pages` branch with path-preserving redirects to
`https://beacle.realairr.cc`. Push when the script reminds you.