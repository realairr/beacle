# Static sites on oracle2 (`realairr.cc`)

Production **https://beacle.realairr.cc/** — static files on **oracle2** (ens3
**`10.0.0.225`**, public **`152.70.4.153`**, Tailscale `100.86.238.117` / `2rd`).

GitHub Pages (`realairr.github.io/beacle`) redirects to `beacle.realairr.cc` only.

## Tailscale vs public HTTPS

`tailscale serve` / Funnel keeps **:443 on `tailscale0` only** (`100.86.238.117`).
It does **not** use `ens3`. Public sites use Caddy with:

```caddyfile
bind 10.0.0.225
```

so **:80/:443** on the Oracle NIC do not conflict with Tailscale (verified on
`2rd`). Funnel example: `https://2rd.tail1ba8cd.ts.net` → `127.0.0.1:8765` —
unchanged.

**TLS:** Let's Encrypt on origin (HTTP-01 on `:80` at `10.0.0.225`). Works with
Cloudflare **Full** and **Full (strict)**. No Flexible mode required.

**Origin CA** is optional; LE is already issued by Caddy. Use Origin CA only if
you turn off public ACME later (`tls` with `/path/to/cloudflare-origin.pem`).

## Firewall

- **VM:** `ufw` inactive; `iptables` INPUT policy ACCEPT (Tailscale `ts-input`
  only filters CGNAT ranges on non-tailscale interfaces).
- **Oracle Cloud:** Security list must allow inbound **TCP 80 and 443** to the
  instance (from `0.0.0.0/0` or Cloudflare IP ranges). If HTTPS from the
  Internet fails, open **443** on the VNIC security list / NSG first.

## One-time setup

```bash
# Caddy (official repo) — see prior install if missing
sudo mkdir -p /var/www/beacle
sudo chown -R caddy:caddy /var/www
sudo cp Caddyfile /etc/caddy/Caddyfile
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
```

**DNS (Cloudflare proxied OK):** `A` `beacle` → **`152.70.4.153`**.

## Publish site files

```bash
./deploy/sites-oracle2/sync-beacle-site.sh oracle2
```

Rebuild the Flutter demo per `site/README.md` when `site/demo/` changes.

## SSH config

Local alias `oracle2` in `~/.ssh/config` must use the current public IP
(**`152.70.4.153`**) and `IdentityFile …/oracle2_ed25519`.

## GitHub Pages redirect

`site/publish-gh-pages-redirect.ps1` — when redirect HTML changes, then
`git push origin gh-pages`.