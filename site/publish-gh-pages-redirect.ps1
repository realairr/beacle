# Replace gh-pages with redirects to https://beacle.realairr.cc/
$ErrorActionPreference = 'Stop'
$prev = $ErrorActionPreference
$RepoRoot = Split-Path $PSScriptRoot -Parent
Set-Location $RepoRoot

$RedirectDir = Join-Path $PSScriptRoot 'gh-pages-redirect'
if (-not (Test-Path $RedirectDir)) { throw "Missing $RedirectDir" }

$work = Join-Path $env:TEMP "beacle-gh-pages-redirect-$(Get-Random)"
New-Item -ItemType Directory -Path $work | Out-Null
try {
  Copy-Item (Join-Path $RedirectDir '*') $work
  Set-Content -Path (Join-Path $work '.nojekyll') -Value '' -NoNewline

  $ErrorActionPreference = 'Continue'
  git stash push -u -m 'publish-gh-pages-redirect' 2>&1 | Out-Null
  $ErrorActionPreference = 'Stop'
  git checkout gh-pages
  Get-ChildItem -Force | Where-Object { $_.Name -ne '.git' } | Remove-Item -Recurse -Force
  Copy-Item (Join-Path $work '*') . -Force
  Copy-Item (Join-Path $work '.nojekyll') . -Force

  git add -A
  $msg = @"
gh-pages: redirect to beacle.realairr.cc

Co-authored-by: OpenBot <335604065+openbotgit[bot]@users.noreply.github.com>
"@
  [System.IO.File]::WriteAllText("$env:TEMP\beacle-ghp.txt", $msg)
  git commit -F "$env:TEMP\beacle-ghp.txt"
  git checkout main
  git stash pop 2>$null
  Write-Host 'gh-pages commit ready. Push with: git push origin gh-pages'
}
finally {
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}