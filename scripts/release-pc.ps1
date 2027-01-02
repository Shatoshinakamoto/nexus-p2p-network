<#
.SYNOPSIS
    Runs the app installer release and the multi-arch image publish on the release PC, one stage at a time.

.DESCRIPTION
    scripts/release-pc.ps1 is the Windows front end for scripts/release_app.py and scripts/release.py
    (docs/commands/release-pc.md). It exists so the release operator never types a secret on a command line
    and never pastes one into a chat: the cosign passphrase and the GHCR token are read with
    Read-Host -AsSecureString, put into this process's environment only for the one child that needs them,
    and removed straight after.

    Stages:
      build    Builds the Windows (NSIS, MSI) and Linux (.deb, .rpm) installers of both apps into
               dist\apps\<app>\<version>\. Needs no secret, so it can run unattended in the background.
      sign     Asks for the cosign passphrase and signs SHA256SUMS of both app folders, then verifies them
               against docs\files\release-signing-key.pub.
      publish  Asks for the GHCR token (and the passphrase), logs Docker in with --password-stdin, and runs
               release.py publish --platforms linux/amd64,linux/arm64 for -Images under -Prefix.
      upload   Verifies, then uploads each app folder to a DRAFT GitHub release (needs the release tags).
      delete-test-images  Deletes the GHCR container packages <prefix-name>-<image> for -Images, only when the
               prefix is a -test prefix (the package name must start with p2p-ai-test-). Needs GHCR_TOKEN with
               delete:packages. Used to remove test pushes, for example an image left unsigned.
      rotate-key  Retires the current key folder %USERPROFILE%\.p2p-ai-release (renamed, never deleted), asks twice
               for a new passphrase of at least 16 characters, runs release.py keygen, limits the new folder to
               the owner and SYSTEM, copies cosign.key + cosign.pub into a dated folder under -BackupDir, and
               writes the new public key to docs\files\release-signing-key.pub for a reviewed commit.

    Inputs and trust boundaries: the repositories (-Root) must be checkouts the operator trusts. Secrets come
    from the keyboard only. All child programs get argument arrays, never a built command string (CWE-78).

    Security: secrets never appear in argv, logs or the console (CWE-214, CWE-532); the token goes to Docker
    on stdin; the environment variables are removed in a finally block even when a stage fails (fail closed).
    Test runs (-AllowDirty) are marked as such in BUILD-INFO and must never be uploaded.

.PARAMETER Stage
    build | sign | publish | upload. Required.

.PARAMETER Root
    Folder that holds the P2P-AI and P2P-AI-IDE checkouts side by side. Default: the parent of this repository.

.PARAMETER DesktopVersion
    Version of the desktop app (tauri.conf.json version with a leading v). Default v0.1.0.

.PARAMETER IdeVersion
    Version of the IDE. Default v0.1.0.

.PARAMETER Apps
    Which apps: desktop, ide or both (default both).

.PARAMETER ImageVersion
    publish: release version of the images. Default v0.1.0-rc.1.

.PARAMETER Prefix
    publish: image name prefix. Default ghcr.io/shatoshinakamoto/p2p-ai-test, so test pushes never land on the
    real image names.

.PARAMETER Images
    publish: comma list of release.py image names. Default gateway,node-go.

.PARAMETER RegistryUser
    publish: GHCR user name. Default Shatoshinakamoto.

.PARAMETER BackupDir
    rotate-key: folder that receives a dated copy of the new key pair. Default D:\P2P-AI-cosign-backup.

.PARAMETER FromEnv
    Read the secrets from the environment instead of the keyboard, so a stage can run unattended:
    COSIGN_PASSWORD (the key passphrase; for rotate-key the NEW passphrase) and GHCR_TOKEN. Each is taken from
    this process first, then from the current user's environment (HKCU\Environment), which the owner sets with
    setx. The values are never printed. See docs/commands/release-pc.md for the risk of keeping them there.

.PARAMETER AllowDirty
    TEST RUNS ONLY: pass --allow-dirty (no release tag needed). Never upload or publish a real release with it.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\release-pc.ps1 -Stage build -AllowDirty
.EXAMPLE
    pwsh -File scripts\release-pc.ps1 -Stage sign -AllowDirty
.EXAMPLE
    pwsh -File scripts\release-pc.ps1 -Stage publish -AllowDirty -Images gateway,node-go,egress
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet('build', 'sign', 'publish', 'upload', 'rotate-key', 'delete-test-images')][string]$Stage,
    [string]$BackupDir = 'D:\P2P-AI-cosign-backup',
    [string]$Root = '',
    [ValidatePattern('^v\d{1,4}\.\d{1,4}\.\d{1,4}(-rc\.\d{1,3})?$')][string]$DesktopVersion = 'v0.1.0',
    [ValidatePattern('^v\d{1,4}\.\d{1,4}\.\d{1,4}(-rc\.\d{1,3})?$')][string]$IdeVersion = 'v0.1.0',
    [ValidateSet('desktop', 'ide', 'both')][string]$Apps = 'both',
    [ValidatePattern('^v\d{1,4}\.\d{1,4}\.\d{1,4}(-rc\.\d{1,3})?$')][string]$ImageVersion = 'v0.1.0-rc.1',
    [ValidatePattern('^[a-z0-9][a-z0-9._/-]{0,200}$')][string]$Prefix = 'ghcr.io/shatoshinakamoto/p2p-ai-test',
    [ValidatePattern('^[a-z0-9-]+(,[a-z0-9-]+)*$')][string]$Images = 'gateway,node-go',
    [ValidatePattern('^[A-Za-z0-9-]{1,39}$')][string]$RegistryUser = 'Shatoshinakamoto',
    [switch]$AllowDirty,
    [switch]$FromEnv
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 leaves $PSScriptRoot empty inside param() defaults, so the default is resolved here.
if (-not $Root) { $Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }
$P2P = Join-Path $Root 'P2P-AI'
$IDE = Join-Path $Root 'P2P-AI-IDE'
$Py = (Get-Command python -ErrorAction Stop).Source
$dirty = @(); if ($AllowDirty) { $dirty = @('--allow-dirty') }
$appList = if ($Apps -eq 'both') { @('desktop', 'ide') } else { @($Apps) }

function Invoke-Step {
    <# Runs one child program from the P2P-AI checkout with an argument array and stops on a non-zero exit. #>
    param([string]$Exe, [string[]]$ArgList)
    Write-Host "==> $Exe $($ArgList -join ' ')"
    Push-Location $P2P
    try { & $Exe @ArgList; if ($LASTEXITCODE -ne 0) { throw "$Exe exited $LASTEXITCODE" } }
    finally { Pop-Location }
}

function Read-Secret {
    <# Reads a secret from the keyboard without echo and returns it as plain text for one child's environment. #>
    param([string]$Prompt)
    $s = Read-Host -Prompt $Prompt -AsSecureString
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

function Get-Secret {
    <# Returns a secret: from the environment with -FromEnv (process first, then the user's), else from the keyboard.
       SECURITY: the value is never written to the console or a log (CWE-532). #>
    param([string]$Name, [string]$Prompt)
    if (-not $FromEnv) { return Read-Secret $Prompt }
    $v = [Environment]::GetEnvironmentVariable($Name, 'Process')
    if (-not $v) { $v = [Environment]::GetEnvironmentVariable($Name, 'User') }
    if (-not $v) { throw "-FromEnv: $Name is not set for this user" }
    return $v
}

function App-Args {
    <# --app/--version (and --repo for the IDE) for release_app.py. #>
    param([string]$App, [switch]$WithRepo)
    $v = if ($App -eq 'desktop') { $DesktopVersion } else { $IdeVersion }
    $a = @('--app', $App, '--version', $v)
    if ($WithRepo -and $App -eq 'ide') { $a += @('--repo', $IDE) }
    return $a
}

try {
    switch ($Stage) {
        'build' {
            foreach ($app in $appList) {
                foreach ($plat in @('windows', 'linux')) {
                    Invoke-Step $Py (@('-I', 'scripts\release_app.py', 'build') + (App-Args $app -WithRepo) + @('--platform', $plat) + $dirty)
                }
            }
        }
        'sign' {
            # SECURITY: the passphrase lives in this process's environment only while release.py runs (CWE-214).
            $env:COSIGN_PASSWORD = Get-Secret 'COSIGN_PASSWORD' 'cosign key passphrase'
            foreach ($app in $appList) {
                Invoke-Step $Py (@('-I', 'scripts\release_app.py', 'sign') + (App-Args $app))
                Invoke-Step $Py (@('-I', 'scripts\release_app.py', 'verify') + (App-Args $app))
            }
        }
        'publish' {
            $token = Get-Secret 'GHCR_TOKEN' 'GHCR token (write:packages)'
            # SECURITY: the token reaches Docker on stdin, never in argv (CWE-214).
            $token | & docker login ghcr.io -u $RegistryUser --password-stdin
            if ($LASTEXITCODE -ne 0) { throw 'docker login ghcr.io failed' }
            $env:REGISTRY_USERNAME = $RegistryUser
            $env:REGISTRY_PASSWORD = $token
            $token = $null
            $env:COSIGN_PASSWORD = Get-Secret 'COSIGN_PASSWORD' 'cosign key passphrase'
            Invoke-Step $Py (@('-I', 'scripts\release.py', 'publish', '--version', $ImageVersion, '--prefix', $Prefix,
                    '--images', $Images, '--platforms', 'linux/amd64,linux/arm64') + $dirty)
            Invoke-Step $Py @('-I', 'scripts\release.py', 'sign', '--version', $ImageVersion)
            Invoke-Step $Py @('-I', 'scripts\release.py', 'verify', '--version', $ImageVersion,
                '--public-key', 'docs\files\release-signing-key.pub', '--images')
        }
        'rotate-key' {
            $kd = Join-Path $env:USERPROFILE '.p2p-ai-release'
            $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
            $p1 = Get-Secret 'COSIGN_PASSWORD' 'new cosign passphrase (at least 16 characters)'
            $p2 = if ($FromEnv) { $p1 } else { Read-Secret 'type it again' }
            if ($p1 -cne $p2) { throw 'the two passphrases differ; nothing was changed' }
            if ($p1.Length -lt 16) { throw 'the passphrase must be at least 16 characters (NIST SP 800-63B); nothing was changed' }
            $p2 = $null
            if (Test-Path (Join-Path $kd 'cosign.key')) {
                # SECURITY: the old key is retired, not deleted, so past signatures can still be explained (AU-10).
                $old = "$kd.retired-$stamp"
                Rename-Item -LiteralPath $kd -NewName (Split-Path -Leaf $old)
                Write-Host "retired the old key folder to $old"
            }
            # SECURITY: owner and SYSTEM only on the key folder, set BEFORE the key is written into it
            # (NIST SP 800-57, CWE-732). /reset first: the folder may exist already, and /inheritance:r alone
            # keeps entries set on it or on a file in it.
            New-Item -ItemType Directory -Path $kd -Force | Out-Null
            & icacls $kd /reset /t | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'icacls failed on the key folder' }
            & icacls $kd /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" 'SYSTEM:(OI)(CI)F' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'icacls failed on the key folder' }
            $env:COSIGN_PASSWORD = $p1
            $p1 = $null
            Invoke-Step $Py @('-I', 'scripts\release.py', 'keygen')
            $bk = Join-Path $BackupDir "key-$stamp"
            New-Item -ItemType Directory -Path $bk -Force | Out-Null
            & icacls $bk /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" 'SYSTEM:(OI)(CI)F' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'icacls failed on the backup folder' }
            Copy-Item (Join-Path $kd 'cosign.key'), (Join-Path $kd 'cosign.pub') -Destination $bk
            Copy-Item (Join-Path $kd 'cosign.pub') -Destination (Join-Path $P2P 'docs\files\release-signing-key.pub') -Force
            $hash = (Get-FileHash -Algorithm SHA256 (Join-Path $kd 'cosign.pub')).Hash.ToLower()
            Write-Host "new key: $kd (backup copy in $bk)"
            Write-Host "new public key written to docs\files\release-signing-key.pub, SHA-256 $hash"
            Write-Host 'Store the new passphrase in your password manager now; the old key folder is kept beside it.'
        }
        'delete-test-images' {
            $base = ($Prefix -split '/')[-1]
            if ($Prefix -notlike 'ghcr.io/*' -or $base -notlike 'p2p-ai-test*') {
                throw 'delete-test-images only deletes -test packages on ghcr.io (prefix ghcr.io/<owner>/p2p-ai-test...)'
            }
            # SECURITY: the token travels in an HTTP header over TLS, never in argv or a URL (CWE-214, CWE-598).
            $headers = @{ Authorization = "Bearer $(Get-Secret 'GHCR_TOKEN' 'GHCR token (delete:packages)')";
                          Accept = 'application/vnd.github+json'; 'X-GitHub-Api-Version' = '2022-11-28' }
            foreach ($img in ($Images -split ',')) {
                $pkg = "$base-$img"
                if ($pkg -notmatch '^p2p-ai-test[a-z0-9-]*$') { throw "refusing to delete $pkg" }
                try {
                    Invoke-RestMethod -Method Delete -Headers $headers -Uri "https://api.github.com/user/packages/container/$pkg" | Out-Null
                    Write-Host "deleted ghcr.io package $pkg"
                } catch {
                    # StrictMode-safe: a network error has no Response.
                    $resp = $_.Exception.Response
                    $code = if ($resp) { [int]$resp.StatusCode } else { 0 }
                    if ($code -eq 404) { Write-Host "no package $pkg (already gone)" } else { throw "deleting $pkg failed: HTTP $code" }
                }
            }
            $headers = $null
        }
        'upload' {
            if ($AllowDirty) { throw 'upload refuses -AllowDirty: test builds are never uploaded' }
            foreach ($app in $appList) { Invoke-Step $Py (@('-I', 'scripts\release_app.py', 'upload') + (App-Args $app)) }
        }
    }
}
finally {
    # SECURITY: remove every secret from the environment, even after a failure (fail closed, CWE-526).
    Remove-Item Env:COSIGN_PASSWORD, Env:REGISTRY_PASSWORD, Env:REGISTRY_USERNAME -ErrorAction SilentlyContinue
    # SECURITY: do not leave the GHCR token in Docker's credential store after a publish (least privilege, IA-5).
    if ($Stage -eq 'publish') { & docker logout ghcr.io | Out-Null }
}
