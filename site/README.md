# Beacle website

**Production:** <https://beacle.realairr.cc/> — static files on **oracle2** behind
Caddy (`deploy/sites-oracle2/`).

**Legacy:** <https://realairr.github.io/beacle/> only redirects to the domain
above (thin `gh-pages` branch; republish with `publish-gh-pages-redirect.ps1`).

- `index.html`, `favicon.ico`, `demo-poster.png` — landing page (plain HTML).
- `shots/` — app screenshots used by the page (copies from `docs/screenshots/`).
- `demo/` — Flutter web build of the panel against fake data; the landing page
  does not embed it at the moment (generated; do not
  edit by hand).
- `demo-src/` — Flutter project used to build the demo.

## Rebuilding the demo

```bash
cd site/demo-src
flutter build web --release --base-href /demo/ --no-web-resources-cdn
# output lands in site/demo-src/build/web
```

Then copy the build over `site/demo/`:

```powershell
Remove-Item -Recurse -Force ..\demo\*
Copy-Item -Recurse -Force .\build\web\* ..\demo\
```

`demo-src/pubspec.yaml` carries the panel version the demo was built from; bump
it when the demo is refreshed.

## Publishing

1. **oracle2:** sync files and reload Caddy if needed — see
   `deploy/sites-oracle2/README.md`.
2. **GitHub redirect:** run `site/publish-gh-pages-redirect.ps1` from repo root
   when redirect HTML changes, then `git push origin gh-pages`.