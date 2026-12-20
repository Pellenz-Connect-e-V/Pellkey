# Builds the signed PellKey installer and publishes it as a GitHub release.
#   .\scripts\release.ps1 -Version 0.2.0
# The release notes come from the section "## [0.2.0] - JJJJ-MM-TT" in CHANGELOG.md (or -Notes).
# Needs: gh (signed in), your update key (default %USERPROFILE%\.tauri\pellkey.key + .pub).
param(
  [Parameter(Mandatory)] [string] $Version,
  [string] $Notes = '',
  [string] $Key = "$env:USERPROFILE\.tauri\pellkey.key",
  [switch] $Draft
)
$ErrorActionPreference = 'Stop'
# PowerShell 5.1 writes a BOM with -Encoding utf8, which breaks JSON readers. Write plain UTF-8.
function Write-Utf8([string] $Path, [string] $Text) { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false)) }
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw "GitHub CLI (gh) fehlt. Installieren: winget install GitHub.cli, danach: gh auth login" }
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$confPath = Join-Path $root 'src-tauri\tauri.conf.json'
$conf = Get-Content $confPath -Raw | ConvertFrom-Json

# 1. The key must match the public key compiled into the app, or nobody could install the update.
if (-not (Test-Path $Key) -or -not (Test-Path "$Key.pub")) { throw "Update-Schlüssel nicht gefunden: $Key (und $Key.pub). Anlegen mit: npx tauri signer generate -w `"$Key`"" }
$pub = (Get-Content "$Key.pub" -Raw).Trim()
if ($conf.plugins.updater.pubkey -ne $pub) { throw "Der öffentliche Schlüssel in tauri.conf.json passt nicht zu $Key.pub." }
$endpoint = $conf.plugins.updater.endpoints[0]
if ($endpoint -notmatch 'github\.com/([^/]+/[^/]+)/releases' -or $endpoint -match '/OWNER/') { throw "Update-Adresse in tauri.conf.json ist nicht gesetzt: $endpoint" }
$repo = $Matches[1]

# 1b. Release notes: the version's section in CHANGELOG.md. The app shows the same text in its
#     update dialog and in "Was ist neu", so a missing entry stops the release.
if (-not $Notes) {
  $changelog = Get-Content (Join-Path $root 'CHANGELOG.md') -Raw -Encoding utf8
  $m = [regex]::Match($changelog, "(?ms)^## \[$([regex]::Escape($Version))\][^\r\n]*\r?\n(.*?)(?=^## \[|\z)")
  $Notes = if ($m.Success) { $m.Groups[1].Value.Trim() } else { '' }
  if (-not $Notes) { throw "CHANGELOG.md hat keinen Abschnitt `"## [$Version] - JJJJ-MM-TT`". Erst den Changelog pflegen." }
}
Write-Host "Release-Notizen für ${Version}:`n$Notes`n"

# 2. Version: never go backwards (the app refuses older versions anyway). The same version is
#    allowed once, for the first release of what is already in the files.
if ([version]$Version -lt [version]$conf.version) { throw "Version $Version ist älter als $($conf.version)." }
Write-Utf8 $confPath ((Get-Content $confPath -Raw -Encoding utf8) -replace '"version": "[^"]+"', "`"version`": `"$Version`"")
$cargo = Join-Path $root 'src-tauri\Cargo.toml'
Write-Utf8 $cargo ((Get-Content $cargo -Raw -Encoding utf8) -replace '(?m)^version = "[^"]+"', "version = `"$Version`"")
$pkg = Join-Path $root 'package.json'
Write-Utf8 $pkg ((Get-Content $pkg -Raw -Encoding utf8) -replace '"version": "[^"]+"', "`"version`": `"$Version`"")

# 3. Tests first: a broken vault format must never ship.
Push-Location (Join-Path $root 'src-tauri')
try { cargo test --quiet; if ($LASTEXITCODE -ne 0) { throw "Tests fehlgeschlagen." } } finally { Pop-Location }

# 4. Build and sign. The key password is typed by you and only lives in this process.
$pw = Read-Host "Passwort für den Update-Schlüssel" -AsSecureString
$env:TAURI_SIGNING_PRIVATE_KEY = Get-Content $Key -Raw
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw))
try {
  Push-Location $root
  npx tauri build
  if ($LASTEXITCODE -ne 0) { throw "Build fehlgeschlagen." }
} finally {
  Pop-Location
  Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY, Env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD -ErrorAction SilentlyContinue
}

$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'src-tauri\target' }

$setup = Join-Path $target "release\bundle\nsis\PellKey_${Version}_x64-setup.exe"
if (-not (Test-Path "$setup.sig")) { throw "Signatur fehlt: $setup.sig" }

# 5. latest.json for the updater.
$asset = Split-Path $setup -Leaf
$latest = [ordered]@{
  version  = $Version
  notes    = $Notes
  pub_date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  platforms = @{ 'windows-x86_64' = @{
    signature = (Get-Content "$setup.sig" -Raw).Trim()
    url = "https://github.com/$repo/releases/download/v$Version/$asset" } }
}
$latestPath = Join-Path (Split-Path $setup) 'latest.json'
Write-Utf8 $latestPath ($latest | ConvertTo-Json -Depth 5)

# 6. Publish.
# Notes go through a file: PowerShell 5.1 mangles quotes and umlauts in arguments for native programs.
$notesPath = Join-Path (Split-Path $setup) 'release-notes.md'
Write-Utf8 $notesPath $Notes
$ghArgs = @("v$Version", $setup, $latestPath, '--repo', $repo, '--title', "PellKey $Version", '--notes-file', $notesPath)
if ($Draft) { $ghArgs += '--draft' }
gh release create @ghArgs
Write-Host "Veröffentlicht: https://github.com/$repo/releases/tag/v$Version"
Write-Host "Jetzt die neue Versionsnummer committen und pushen (tauri.conf.json, Cargo.toml, Cargo.lock, package.json)."
