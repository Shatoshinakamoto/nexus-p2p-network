<#
.SYNOPSIS
    One-command setup for a compute supplier's peer node on Windows (Docker Desktop).

.DESCRIPTION
    deploy/peer-node/setup.ps1 is the Windows twin of deploy/peer-node/setup.sh. It turns the
    three things a gateway operator hands a compute supplier (the gateway's https node address,
    its public key and an enrollment token) into a running peer node: it checks Docker, validates
    every value, writes deploy/peer-node/.env, gateway\ and secrets\, cross-checks the key against
    the live gateway, downloads the model once and starts p2p-node + ollama with
    deploy/peer-node/compose.yml. With -Sandbox it also starts the optional sandbox runner
    (docs/features/sandbox-runner.md); with -Web the optional web runner and its egress proxy
    (docs/features/web-fetch.md). Run from a release archive, it takes the signed images listed
    in the archive's RELEASE-IMAGES.env by itself. Every option is described in
    docs/commands/peer-node-setup.md.

    Inputs and trust boundaries:
      - Parameters and the token file/prompt: operator input, allow-list validated with the same
        rules as deploy/node-native-entrypoint.sh (CWE-20, OWASP ASVS V5.1).
      - The gateway's GET /v1/node/identity answer over https: untrusted network data, only
        compared with the key the operator gave (CWE-345).
      - RELEASE-IMAGES.env of a release archive (two folders up): read as text, never run; a value
        is used only when it is an allow-listed image reference pinned by digest (CWE-20, CWE-78).
    Outputs: .env (no secret), gateway\gateway_public_key_hex, gateway\ca.pem (optional),
      secrets\enroll_token, then the running Compose project.

    Security:
      - The enrollment token is never a parameter value (visible in process listings and
        history, CWE-214): it comes from -TokenFile, -TokenStdin or a hidden prompt, and is
        written only to secrets\enroll_token. It is never printed.
      - secrets\ gets an ACL with inheritance removed and full control for the current user only
        (CWE-732). Docker Desktop reads it as that user.
      - The node container has no way out of its own: its gateway connection goes through the
        gateway relay, which tunnels to the gateway's host:port and nothing else and refuses private
        addresses unless -GatewayOnLan opens them for that one target; loopback and link-local never
        (NIST SC-7, CWE-918). Only the Go node can use the relay: -Lang other than go adds
        compose.direct-gateway.yml (the node then reaches the gateway, and this PC's LAN, directly)
        and says so (accepted risk).
      - Only https:// gateway URLs are accepted (CWE-319). The certificate is verified against the
        Windows trust store, or the given CA, including the host name; TLS 1.2 minimum
        (CWE-295, NIST SP 800-52r2). There is no switch to turn verification off.
      - Files are written to a temporary file and moved into place, UTF-8 without BOM and LF line
        ends (a BOM would corrupt the token). Existing config is kept unless -Force.
      - Runs as the current user; needs Docker Desktop access, never Administrator.
    Dependencies: Windows PowerShell 5.1 (.NET Framework 4.7.1+) or PowerShell 7, Docker Desktop
    with Compose v2. No modules are installed.

.PARAMETER GatewayUrl
    The gateway's node address, https://host[:port]. http:// is refused.
.PARAMETER GatewayId
    The gateway's id, [A-Za-z0-9._-], max 64 characters.
.PARAMETER GatewayOnLan
    The gateway has a private address (your LAN, a VPN, this PC, host.docker.internal): let the
    gateway relay connect to that one address. Default: public addresses only.
.PARAMETER PubKey
    The gateway's public node key, 64 hex characters. Or use -PubKeyFile.
.PARAMETER PubKeyFile
    A file holding the gateway's public node key.
.PARAMETER TokenFile
    A file holding the enrollment token. Without it (and without -TokenStdin) you are asked for
    it with hidden input.
.PARAMETER TokenStdin
    Read the enrollment token from standard input (one line).
.PARAMETER Token
    Not accepted: present only to refuse a token given on the command line.
.PARAMETER Name
    Node name shown to the gateway operator. Default: this computer's name.
.PARAMETER Models
    Comma-separated Ollama models to serve. Default: llama3.2:1b.
.PARAMETER Lang
    Node implementation: go (default), rust, cpp, typescript or python.
.PARAMETER Image
    Use this node image instead of building one (pin it by digest). In a release archive the
    default is the signed image from RELEASE-IMAGES.env.
.PARAMETER CaFile
    CA bundle (PEM) when the gateway certificate comes from a private CA.
.PARAMETER Pin
    SHA-256 of the gateway's leaf certificate (64 hex), checked as well as the chain. Up to four
    separated by commas: the current certificate plus backups for a rotation.
.PARAMETER Gpus
    GPUs to report: "none" or vendor:model:vram_gb[,...], for example "nvidia:RTX 4090:24".
.PARAMETER Amd
    Not available in Docker on Windows (no AMD GPU passthrough). Use -HostOllama: the Ollama installed on this PC uses the AMD GPU.
.PARAMETER HostOllama
    Use the Ollama installed on this host through the allow-listing ollama-guard proxy (the recommended way to use an AMD GPU on Windows). Pull the models on the host; declare the GPU with -Gpus. Opt-in.
.PARAMETER Nvidia
    Give Ollama the NVIDIA GPU (Docker Desktop with the WSL 2 GPU support).
.PARAMETER NoBuild
    Do not build images: use the p2p-ai/* images already on this host (implied by -Image).
.PARAMETER Preset
    A bundle of options: minimal (node + Ollama), dev (+ sandbox on Debian 12), dev-debian12, dev-ubi9, dev-ubuntu2604
    (+ sandbox on that OS), dev-all (a node + sandbox pair on each of the three OSes, one shared Ollama), dev-web, dev-systems and dev-data (one toolkit image on Debian 12), gpu (+ NVIDIA). An explicit -Sandbox or -Nvidia wins over the preset.
.PARAMETER Sandbox
    Also run the sandbox runner, so the gateway can run signed jobs here (any -Lang; only the Go
    node takes runs with inputs or workspace tools): base,
    dev-core-debian12, dev-core-ubi9, dev-core-ubuntu2604, dev-systems-debian12, dev-data-debian12, dev-web-debian12, dev-systems-ubuntu2604, dev-systems-ubi9, dev-data-ubuntu2604 or dev-data-ubi9. A comma-separated list runs one node + runner pair per OS,
    each its own node (own identity, name "<name>-<os>") that the gateway operator approves separately.
    Off by default: without it the node refuses every job.
.PARAMETER SandboxImage
    Use this runner image instead of building one (pin it by digest). Needs -Sandbox. In a release
    archive the default is the signed one from RELEASE-IMAGES.env.
.PARAMETER Web
    Also run the web runner and its egress proxy, so the gateway's web_fetch tool can read public
    pages through this PC (-Lang go only; the first node only with several OSes): docs
    (documentation and package sites only, the safer choice) or open (every public host). Private
    and LAN addresses are refused in both. Off by default.
.PARAMETER ComposeFile
    Extra Compose override file names in this folder, added after compose.yml.
.PARAMETER CpuCores
    CPU cores to report, 1-4096. Default: detected.
.PARAMETER RamGb
    RAM in GiB to report, for example 31.5. Default: detected.
.PARAMETER NoGatewayCheck
    Do not contact the gateway before starting.
.PARAMETER NoStart
    Write the files only; do not download the model or start.
.PARAMETER Force
    Replace an existing .env, key or token.
.PARAMETER Yes
    Never prompt (fail instead when something is missing).

.EXAMPLE
    .\deploy\peer-node\setup.ps1 -GatewayUrl https://gw.example.org:8090 -GatewayId p2p-gateway `
        -PubKey 0123...cdef -TokenFile $HOME\Downloads\enroll_token

.NOTES
    Exit codes: 0 started (or files written with -NoStart), 1 usage, 2 invalid value,
    3 host check failed, 4 gateway check failed, 5 docker compose failed.
#>
[CmdletBinding()]
param(
    [string]$GatewayUrl = "",
    [string]$GatewayId = "",
    [switch]$GatewayOnLan,
    [string]$PubKey = "",
    [string]$PubKeyFile = "",
    [string]$TokenFile = "",
    [switch]$TokenStdin,
    [string]$Token = "",
    [string]$Name = "",
    [string]$Models = "llama3.2:1b",
    [string]$Lang = "go",
    [string]$Image = "",
    [string]$CaFile = "",
    [string]$Pin = "",
    [string]$Gpus = "",
    [switch]$Nvidia,
    [switch]$Amd,
    [switch]$HostOllama,
    [switch]$NoBuild,
    [string]$Preset = "",
    [string]$Sandbox = "",
    [string]$SandboxImage = "",
    [string]$Web = "",
    [string[]]$ComposeFile = @(),
    [string]$CpuCores = "",
    [string]$RamGb = "",
    [switch]$NoGatewayCheck,
    [switch]$NoStart,
    [switch]$Force,
    [switch]$Yes
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = "Stop"
$here = $PSScriptRoot

# Deprecation notice (ADR-025, 2026-11-17): replaced by deploy/volunteer and the desktop app; still works until
# the release after 2026-11-17. Written to stderr only, so output parsing and exit codes are unchanged.
[Console]::Error.WriteLine("setup: NOTE deploy/peer-node is deprecated (ADR-025) and will be removed after the next release; use deploy/volunteer or the P2P-AI desktop app")

# Same patterns as deploy/node-native-entrypoint.sh and setup.sh (keep them in step).
# SECURITY: \A...\z anchors and -cmatch (case-sensitive), so nothing outside the allow-list and
# no trailing newline can pass (CWE-20).
$NameRe = '\A[A-Za-z0-9._-]{1,64}\z'
$HttpsRe = '\Ahttps://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/?\z'
$Hex64Re = '\A[0-9a-f]{64}\z'
$PinListRe = '\A[0-9a-f]{64}(,[0-9a-f]{64}){0,3}\z'
$ModelRe = '[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}'
$GpuRe = '(nvidia|amd|intel|apple|other):[A-Za-z0-9 ._()+-]{1,64}:[0-9]{1,4}(\.[0-9]{1,2})?'
$TokenRe = '\A[!-~]{16,512}\z'

function Stop-Setup([int]$Code, [string]$Message) {
    # The message never contains the token.
    [Console]::Error.WriteLine("setup: $Message")
    exit $Code
}
function Write-Step([string]$Message) { Write-Host "==> $Message" }
function Write-Warn([string]$Message) { [Console]::Error.WriteLine("setup: warning: $Message") }

function Read-Answer([string]$Prompt) {
    # Interactive only: under -Yes, or without a console, there is no answer.
    if ($Yes -or [Console]::IsInputRedirected) { return "" }
    return (Read-Host -Prompt $Prompt)
}

function Write-SetupFile([string]$Path, [string]$Content) {
    # Atomic write: temp file in the same folder, then move, so nobody reads a partial file.
    # UTF-8 without BOM and LF line ends: the containers read these files.
    $tmp = Join-Path (Split-Path -Parent $Path) (".setup." + [Guid]::NewGuid().ToString("N"))
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($tmp, ($Content -replace "`r", "") + "`n", $enc)
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

function Set-OwnerOnly([string]$Dir) {
    # SECURITY: protect the folder from inherited permissions and grant only the current user
    # full control (CWE-732). Files created inside inherit this ACL.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $me, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
    $acl.AddAccessRule($rule)
    # SECURITY: write only the access list (DACL). Set-Acl with a fresh object also tries the audit list and fails
    # with "SeSecurityPrivilege" when the folder already exists (found on the PC when setup.ps1 -Force ran a second
    # time); the DirectoryInfo call touches only the sections that were changed, so it needs no extra privilege.
    $di = New-Object System.IO.DirectoryInfo($Dir)
    if ($PSVersionTable.PSEdition -eq "Core") { [System.IO.FileSystemAclExtensions]::SetAccessControl($di, $acl) } else { $di.SetAccessControl($acl) }
}

# SECURITY: refuse the token as a parameter instead of silently accepting it (CWE-214).
if ($Token -ne "") { Stop-Setup 1 "the token is not accepted on the command line; use -TokenFile or -TokenStdin" }
# Refuse to replace a working setup by accident, before anything is asked or contacted.
if ((Test-Path -LiteralPath (Join-Path $here ".env")) -and -not $Force) {
    Stop-Setup 1 "$here\.env exists; rerun with -Force to replace it (the node identity key is kept either way)"
}

# ---- 1. Host checks.
Write-Step "Checking Docker"
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Stop-Setup 3 "docker is not installed (https://docs.docker.com/desktop/)" }
& docker compose version *> $null
if ($LASTEXITCODE -ne 0) { Stop-Setup 3 "the Docker Compose v2 plugin is missing ('docker compose version' failed)" }
if (-not $NoStart) {
    & docker info *> $null
    if ($LASTEXITCODE -ne 0) { Stop-Setup 3 "cannot talk to Docker (is Docker Desktop running?)" }
}

# ---- 2. Collect and validate values.
if ($GatewayUrl -eq "") { $GatewayUrl = Read-Answer "Gateway node address (https://host:port)" }
$GatewayUrl = $GatewayUrl.TrimEnd("/")
if ($GatewayUrl -cnotmatch $HttpsRe) { Stop-Setup 2 "-GatewayUrl must be https://host[:port] (got an invalid or non-https value)" }
# The gateway relay's one target: host:port of the gateway URL (port 443 when the URL names none). The
# same rules as setup.sh and deploy/volunteer/setup.sh (keep them in step).
$relayTarget = $GatewayUrl.Substring("https://".Length)
if (-not $relayTarget.Contains(":")) { $relayTarget = "${relayTarget}:443" }
$relayName = $relayTarget.Substring(0, $relayTarget.LastIndexOf(":"))
$relayPort = [int]$relayTarget.Substring($relayTarget.LastIndexOf(":") + 1)
if ($relayPort -lt 1 -or $relayPort -gt 65535) { Stop-Setup 2 "-GatewayUrl: the port must be 1-65535" }
# SECURITY: fail early with a clear message instead of a relay that refuses to start. Loopback and
# link-local are never reachable through the relay (CWE-918); a private address needs the explicit switch.
if ($relayName -cmatch '\A(127\.|169\.254\.|0\.)' -or $relayName -eq "localhost") {
    Stop-Setup 2 "-GatewayUrl: a loopback or link-local gateway cannot be reached from a container; use host.docker.internal or this PC's own address with -GatewayOnLan"
}
if (-not $GatewayOnLan -and $relayName -cmatch '\A(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)') {
    Stop-Setup 2 "-GatewayUrl has a private address; add -GatewayOnLan if the gateway really is on your LAN or this PC"
}
if ($GatewayId -eq "") { $GatewayId = Read-Answer "Gateway id" }
if ($GatewayId -cnotmatch $NameRe) { Stop-Setup 2 "-GatewayId is missing or invalid ([A-Za-z0-9._-], max 64)" }

if ($PubKeyFile -ne "") {
    if (-not (Test-Path -LiteralPath $PubKeyFile -PathType Leaf)) { Stop-Setup 2 "-PubKeyFile is not readable" }
    $PubKey = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $PubKeyFile))
}
if ($PubKey -eq "") { $PubKey = Read-Answer "Gateway public key (64 hex)" }
$PubKey = ($PubKey -replace '\s', '').ToLowerInvariant()
if ($PubKey -cnotmatch $Hex64Re) { Stop-Setup 2 "the gateway public key must be 64 hex characters" }

if ($Name -eq "") {
    # Default: the computer name, cut down to the allowed characters.
    $Name = ($env:COMPUTERNAME -replace '[^A-Za-z0-9._-]', '-').Trim('-')
    if ($Name.Length -gt 64) { $Name = $Name.Substring(0, 64) }
    if ($Name -eq "") { $Name = "peer-node" }
}
if ($Name -cnotmatch $NameRe) { Stop-Setup 2 "-Name is invalid ([A-Za-z0-9._-], max 64)" }
if ($Models -cnotmatch "\A$ModelRe(,$ModelRe)*\z") { Stop-Setup 2 "-Models must be comma-separated Ollama tags" }
if (@("go", "rust", "cpp", "typescript", "python") -cnotcontains $Lang) { Stop-Setup 2 "-Lang must be go, rust, cpp, typescript or python" }
# ADR-034 (2026-11-23): only the Go node is offered in setups while the network layout is tested; the other nodes are
# deprecated (code kept). Our own tests set P2P_ALLOW_DEPRECATED_NODE=1. SECURITY: deny by default.
if ($Lang -ne "go" -and $env:P2P_ALLOW_DEPRECATED_NODE -ne "1") {
    Stop-Setup 2 "-Lang ${Lang}: the $Lang node is deprecated (ADR-034 in docs/DECISIONS.md); use -Lang go (the default)"
}
if ($Lang -ne "go") { Write-Warn "the $Lang node is deprecated (ADR-034) and kept for tests only" }
if ($Image -ne "") {
    if ($Image -cnotmatch '\A[a-z0-9][a-z0-9._/:-]{0,199}(@sha256:[0-9a-f]{64})?\z') { Stop-Setup 2 "-Image is not a valid image reference" }
    if ($Image -notlike "*@sha256:*") { Write-Warn "-Image is not pinned by digest; a re-pushed tag could change what runs." }
}
# The sandbox runner (docs/features/sandbox-runner.md): a fixed list of images, any node language.
# Presets (docs/commands/peer-node-setup.md): sugar over existing options, allow-listed (CWE-20). An
# explicit -Sandbox or -Nvidia always wins.
switch -CaseSensitive ($Preset) {
    { $_ -in @("", "minimal") } { }
    { $_ -in @("dev", "dev-debian12") } { if ($Sandbox -eq "") { $Sandbox = "dev-core-debian12" } }
    "dev-ubi9" { if ($Sandbox -eq "") { $Sandbox = "dev-core-ubi9" } }
    "dev-ubuntu2604" { if ($Sandbox -eq "") { $Sandbox = "dev-core-ubuntu2604" } }
    "dev-all" { if ($Sandbox -eq "") { $Sandbox = "dev-core-debian12,dev-core-ubi9,dev-core-ubuntu2604" } }
    # PRC-B-24: the toolkit images run alone (one pair), each is a fixed allow-listed name.
    "dev-web" { if ($Sandbox -eq "") { $Sandbox = "dev-web-debian12" } }
    "dev-systems" { if ($Sandbox -eq "") { $Sandbox = "dev-systems-debian12" } }
    "dev-data" { if ($Sandbox -eq "") { $Sandbox = "dev-data-debian12" } }
    "gpu" { $Nvidia = [switch]$true }
    default { Stop-Setup 2 "-Preset must be minimal, dev, dev-debian12, dev-ubi9, dev-ubuntu2604, dev-all, dev-web, dev-systems, dev-data or gpu" }
}
# A list means several pairs: the first is the primary (compose.yml's own `sandbox`), the others come
# from compose.os.<os>.yml. Each entry is allow-listed and may appear once (CWE-20).
$ExtraOs = @()
if ($Sandbox -ne "") {
    $sbMsg = "-Sandbox must be base, dev-core-debian12, dev-core-ubi9, dev-core-ubuntu2604, dev-systems-debian12, dev-data-debian12, dev-web-debian12, dev-systems-ubuntu2604, dev-systems-ubi9, dev-data-ubuntu2604 or dev-data-ubi9 (or a comma-separated list)"
    if ($Sandbox -cnotmatch '\A[a-z0-9,-]{1,120}\z') { Stop-Setup 2 $sbMsg }
    $sbList = $Sandbox.Split(",")
    $seen = @()
    foreach ($o in $sbList) {
        if (@("base", "dev-core-debian12", "dev-core-ubi9", "dev-core-ubuntu2604", "dev-systems-debian12", "dev-data-debian12", "dev-web-debian12", "dev-systems-ubuntu2604", "dev-systems-ubi9", "dev-data-ubuntu2604", "dev-data-ubi9") -cnotcontains $o) { Stop-Setup 2 $sbMsg }
        if ($seen -ccontains $o) { Stop-Setup 2 "-Sandbox lists $o twice" }
        $seen += $o
    }
    $Sandbox = $sbList[0]
    foreach ($o in ($sbList | Select-Object -Skip 1)) {
        if ($o -ceq "base") { Stop-Setup 2 "-Sandbox: base can only be the first entry" }
        # Only dev-core-<os> images have a per-OS Compose file (compose.os.<os>.yml); dev-systems-*, dev-data-* and dev-web-* run alone.
        if (-not $o.StartsWith("dev-core-")) { Stop-Setup 2 "-Sandbox: $o can only be the first entry (only dev-core-* images can follow it)" }
        $ExtraOs += $o.Substring("dev-core-".Length)
    }
    if ($ExtraOs.Count -gt 0) {
        if ($SandboxImage -ne "") { Stop-Setup 1 "-SandboxImage is for a single OS; several OSes use p2p-ai/sandbox:<os>" }
    }
}
# The web runner (docs/features/web-fetch.md): two allow-listed modes, Go node only (the other node
# languages refuse P2P_NODE_WEB_SOCKET at start, so a mismatch is caught here first; CWE-20).
if ($Web -ne "") {
    if (@("docs", "open") -cnotcontains $Web) { Stop-Setup 2 "-Web must be docs or open" }
    if ($Lang -ne "go") { Stop-Setup 2 "-Web needs -Lang go (only the Go node forwards web_fetch)" }
}
if ($SandboxImage -ne "") {
    if ($Sandbox -eq "") { Stop-Setup 1 "-SandboxImage needs -Sandbox" }
    if ($SandboxImage -cnotmatch '\A[a-z0-9][a-z0-9._/:-]{0,199}(@sha256:[0-9a-f]{64})?\z') { Stop-Setup 2 "-SandboxImage is not a valid image reference" }
    if ($SandboxImage -notlike "*@sha256:*") { Write-Warn "-SandboxImage is not pinned by digest; a re-pushed tag could change what runs." }
}

# Release archive (docs/features/release-products.md): RELEASE-IMAGES.env at the archive's top lists the
# signed images by registry digest. When it is there, the node image for -Lang and the runner images for
# -Sandbox come from it, unless -Image / -SandboxImage name one (the operator wins).
# SECURITY: the file is read as text, never run (CWE-78); a value is used only when it matches the image
# allow-list and is pinned by digest, so a tag that can be re-pushed is never taken from it (CWE-20,
# CWE-494). Anything else is ignored and the usual default (build, or local image) applies.
$releaseEnv = Join-Path (Split-Path (Split-Path $here -Parent) -Parent) "RELEASE-IMAGES.env"
$relSandboxExtra = @()  # @{Os="DEBIAN12"; Ref="..."} for the extra OSes of a -Sandbox list
$egressImage = ""       # the gateway relay's image (and the web proxy's); empty = p2p-ai/egress:dev
function ConvertTo-ReleaseName([string]$Value) { return $Value.ToUpperInvariant().Replace("-", "_") }
# The pinned reference RELEASE-IMAGES.env gives $Key, or "".
function Get-ReleaseImage([string]$Key) {
    foreach ($line in Get-Content -LiteralPath $releaseEnv) {
        if ($line.StartsWith("$Key=", [StringComparison]::Ordinal)) {
            $val = $line.Substring($Key.Length + 1)
            if ($val -cmatch '\A[a-z0-9][a-z0-9._/:-]{0,199}@sha256:[0-9a-f]{64}\z') { return $val }
            return ""
        }
    }
    return ""
}
if (Test-Path -LiteralPath $releaseEnv -PathType Leaf) {
    if ($Image -eq "") {
        $Image = Get-ReleaseImage "P2P_NODE_IMAGE_$(ConvertTo-ReleaseName $Lang)"
        if ($Image -ne "") { Write-Step "Node image from RELEASE-IMAGES.env: $Image" }
    }
    if ($Sandbox -ne "" -and $SandboxImage -eq "") {
        $SandboxImage = Get-ReleaseImage "P2P_SANDBOX_IMAGE_$(ConvertTo-ReleaseName $Sandbox)"
        if ($SandboxImage -ne "") { Write-Step "Runner image from RELEASE-IMAGES.env: $SandboxImage" }
    }
    # The gateway relay (and the web runner's egress proxy) run the signed egress image when the release has one.
    $egressImage = Get-ReleaseImage "P2P_EGRESS_IMAGE"
    if ($egressImage -ne "") { Write-Step "Relay image from RELEASE-IMAGES.env: $egressImage" }
    foreach ($o in $ExtraOs) {
        $ref = Get-ReleaseImage "P2P_SANDBOX_IMAGE_DEV_CORE_$(ConvertTo-ReleaseName $o)"
        if ($ref -ne "") {
            $relSandboxExtra += @{ Os = (ConvertTo-ReleaseName $o); Ref = $ref }
            Write-Step "Runner image for $o from RELEASE-IMAGES.env: $ref"
        }
    }
}
if ($Image -ne "" -and $Sandbox -ne "" -and $SandboxImage -eq "" -and $ExtraOs.Count -eq 0) { Stop-Setup 1 "-Image starts without building, so -Sandbox then needs -SandboxImage too (or a release archive that lists that runner image)" }
# -Web without a build (-Image or -NoBuild): release archives do not list the web runner and proxy images
# yet, so they must already be on this PC. Checked before anything is written, so the start never looks
# for an image of that name in a registry instead (CWE-494).
$egressRef = if ($egressImage -ne "") { $egressImage } else { "p2p-ai/egress:dev" }
if ($Web -ne "" -and -not $NoStart -and ($Image -ne "" -or $NoBuild)) {
    & docker image inspect p2p-ai/web-runner:dev $egressRef *> $null
    if ($LASTEXITCODE -ne 0) { Stop-Setup 1 "-Web without a build needs the images p2p-ai/web-runner:dev and $egressRef on this PC (build them first: cd $here; docker compose --profile web build web egress)" }
}
# The gateway relay runs on every peer node. Without a build and without a signed relay image from the release,
# its local image must already be here, so the start never looks for an image of that name in a registry
# (CWE-494). Checked before anything is written.
if (-not $NoStart -and $egressImage -eq "" -and ($Image -ne "" -or $NoBuild)) {
    & docker image inspect p2p-ai/egress:dev *> $null
    if ($LASTEXITCODE -ne 0) { Stop-Setup 1 "without a build the gateway relay needs the image p2p-ai/egress:dev on this PC (build it first: cd $here; docker compose build gateway-relay)" }
}
if ($Pin -ne "") {
    $Pin = ($Pin -replace '[: ]', '').ToLowerInvariant()
    # SECURITY: one to four digests, comma-separated (backup pins); anything else stops the setup (CWE-20).
    if ($Pin -cnotmatch $PinListRe) { Stop-Setup 2 "-Pin must be 64 hex characters (SHA-256 of the leaf certificate), or up to four separated by commas" }
}
$caCert = $null
if ($CaFile -ne "") {
    if (-not (Test-Path -LiteralPath $CaFile -PathType Leaf)) { Stop-Setup 2 "-CaFile is not readable" }
    $caPem = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $CaFile))
    if ($caPem -notmatch '-----BEGIN CERTIFICATE-----') { Stop-Setup 2 "-CaFile is not a PEM certificate bundle" }
    # The first certificate in the bundle is the trust anchor for the live check.
    $b64 = ([regex]::Match($caPem, '-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', 'Singleline')).Groups[1].Value -replace '\s', ''
    $caCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($b64))
}
if ($Gpus -ne "" -and $Gpus -ne "none" -and $Gpus -cnotmatch "\A$GpuRe(,$GpuRe)*\z") {
    Stop-Setup 2 "-Gpus must be none or vendor:model:vram_gb[,...], e.g. nvidia:RTX 4090:24"
}
if ($CpuCores -ne "" -and ($CpuCores -cnotmatch '\A[1-9][0-9]{0,3}\z' -or [int]$CpuCores -gt 4096)) { Stop-Setup 2 "-CpuCores must be 1-4096" }
if ($RamGb -ne "" -and ($RamGb -cnotmatch '\A[0-9]{1,6}(\.[0-9]{1,2})?\z' -or $RamGb -cmatch '\A0+(\.0+)?\z')) { Stop-Setup 2 "-RamGb must be a number above 0" }
foreach ($f in $ComposeFile) {
    # SECURITY: a plain file name inside this folder only, so COMPOSE_FILE cannot point elsewhere (CWE-22).
    if ($f -cnotmatch '\A[A-Za-z0-9._-]{1,64}\.ya?ml\z') { Stop-Setup 2 "-ComposeFile must be a .yml file name in $here" }
    if (-not (Test-Path -LiteralPath (Join-Path $here $f) -PathType Leaf)) { Stop-Setup 2 "-ComposeFile $f not found in $here" }
}
# One node per OS, named "<name>-<os>"; the gateway's limit is 64 characters (CWE-20).
$PrimarySuffix = $Sandbox -replace '^dev-core-', ''
if ($ExtraOs.Count -gt 0 -and ($Name.Length + 12) -gt 64) { Stop-Setup 2 "-Name is too long for several OSes (at most 52 characters, a suffix is added)" }
if ($Amd) { Stop-Setup 2 "-Amd is not supported in Docker on Windows (no AMD GPU passthrough). Use -HostOllama -Gpus ""amd:RX 7900 XT:20"": the Ollama installed on this PC uses the AMD GPU, behind the allow-listing ollama-guard proxy. See docs/tutorials/host-ollama-amd.md." }
if ($HostOllama -and $Nvidia) { Stop-Setup 2 "-HostOllama replaces the bundled Ollama: do not combine it with -Nvidia (declare the GPU with -Gpus)." }
if (($Nvidia -or $HostOllama) -and $Gpus -eq "") { Write-Warn "-Nvidia/-HostOllama without -Gpus: the gateway will see this node as CPU-only." }

# ---- 3. Enrollment token. SECURITY: held in memory only until it is written to the secret file.
$tokenValue = ""
$tokenPath = Join-Path $here "secrets\enroll_token"
if ($TokenFile -ne "") {
    if (-not (Test-Path -LiteralPath $TokenFile -PathType Leaf)) { Stop-Setup 2 "-TokenFile is not readable" }
    $tokenValue = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $TokenFile)) -replace "[`r`n]", ""
} elseif ($TokenStdin) {
    $tokenValue = ([Console]::In.ReadLine()) -replace "[`r`n]", ""
} elseif ((Test-Path -LiteralPath $tokenPath) -and -not $Force) {
    $tokenValue = [System.IO.File]::ReadAllText($tokenPath) -replace "[`r`n]", ""
    Write-Step "Keeping the existing secrets\enroll_token"
} elseif (-not $Yes -and -not [Console]::IsInputRedirected) {
    $secure = Read-Host -Prompt "Enrollment token (hidden)" -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $tokenValue = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}
# Strip a UTF-8 BOM a Windows editor may have added to the token file.
$tokenValue = $tokenValue.TrimStart([char]0xFEFF)
if ($tokenValue -cnotmatch $TokenRe) { Stop-Setup 2 "the enrollment token is missing or invalid (16-512 printable characters, no spaces)" }

# ---- 4. Cross-check the key with the live gateway.
if (-not $NoGatewayCheck) {
    Write-Step "Checking the gateway at $GatewayUrl"
    # The certificate check runs inside HttpClient on a worker thread, where a PowerShell script
    # block cannot run, so it is a small C# class compiled in memory (no file, no download).
    if (-not ("P2PSetupTls" -as [type])) {
        $tlsSource = @"
using System;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class P2PSetupTls {
    // GET url over https and return the body (at most 4 KiB). The leaf certificate's SHA-256
    // (hex) is returned in leafSha256 for the pin check.
    // SECURITY: a certificate the system trusts is accepted; otherwise, when ca is given, the
    // chain must end at exactly that CA. A host name mismatch is always refused (CWE-295).
    // TLS 1.2 minimum (NIST SP 800-52r2); verification is never switched off.
    public static string Get(string url, X509Certificate2 ca, bool allowTls13, out string leafSha256) {
        string leaf = "";
        var handler = new HttpClientHandler();
        // 12288 = Tls13, offered only on .NET (PowerShell 7); .NET Framework may lack it.
        handler.SslProtocols = allowTls13 ? (SslProtocols.Tls12 | (SslProtocols)12288) : SslProtocols.Tls12;
        handler.ServerCertificateCustomValidationCallback = (req, cert, chain, errors) => {
            using (var sha = SHA256.Create()) {
                leaf = BitConverter.ToString(sha.ComputeHash(cert.RawData)).Replace("-", "").ToLowerInvariant();
            }
            if (errors == SslPolicyErrors.None) return true;
            if (ca == null || errors != SslPolicyErrors.RemoteCertificateChainErrors) return false;
            using (var c = new X509Chain()) {
                c.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                c.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                c.ChainPolicy.ExtraStore.Add(ca);
                if (!c.Build(cert)) return false;
                var root = c.ChainElements[c.ChainElements.Count - 1].Certificate;
                return root.Thumbprint == ca.Thumbprint;
            }
        };
        using (var client = new HttpClient(handler)) {
            client.Timeout = TimeSpan.FromSeconds(15);
            client.MaxResponseContentBufferSize = 4096;
            string body = client.GetStringAsync(url).GetAwaiter().GetResult();
            leafSha256 = leaf;
            return body;
        }
    }
}
"@
        # PowerShell 7 compiles against the whole .NET reference set by default; Windows
        # PowerShell 5.1 needs System.Net.Http named. Naming it on 7 would drop the defaults.
        try {
            if ($PSVersionTable.PSEdition -eq "Core") { Add-Type -TypeDefinition $tlsSource }
            else { Add-Type -ReferencedAssemblies System.Net.Http -TypeDefinition $tlsSource }
        } catch {
            Stop-Setup 3 "cannot prepare the TLS check on this PowerShell ($($PSVersionTable.PSVersion)); rerun with -NoGatewayCheck"
        }
    }
    $leafSha = ""
    try {
        $identity = [P2PSetupTls]::Get("$GatewayUrl/v1/node/identity", $caCert, ($PSVersionTable.PSEdition -eq "Core"), [ref]$leafSha)
    } catch {
        Stop-Setup 4 "cannot reach $GatewayUrl/v1/node/identity over verified https (wrong address, firewall, or certificate not trusted; for a private CA pass -CaFile)"
    }
    # The answer is untrusted: extract only allow-listed values with fixed patterns.
    $liveKey = [regex]::Match($identity, '"gateway_public_key_hex"\s*:\s*"([0-9a-f]{64})"').Groups[1].Value
    $liveId = [regex]::Match($identity, '"gateway_id"\s*:\s*"([A-Za-z0-9._-]{1,64})"').Groups[1].Value
    if ($liveKey -eq "") { Stop-Setup 4 "the gateway answered, but not with a valid identity" }
    # SECURITY: a different key means a wrong gateway or someone in the middle (CWE-345).
    if ($liveKey -cne $PubKey) { Stop-Setup 4 "the gateway's public key does not match the one you were given; do not continue, ask the gateway operator" }
    if ($liveId -cne $GatewayId) { Stop-Setup 4 "the gateway reports id '$liveId', not '$GatewayId'" }
    Write-Step "Gateway key and id match"
    if ($Pin -ne "") {
        # The live certificate must be one of the pins (current or backup).
        if (($Pin -split ',') -cnotcontains $leafSha) { Stop-Setup 4 "the gateway certificate does not match -Pin" }
        Write-Step "Certificate pin matches"
    }
}

# ---- 5. Write the configuration.
$gwDir = Join-Path $here "gateway"
$secDir = Join-Path $here "secrets"
New-Item -ItemType Directory -Force -Path $gwDir, $secDir | Out-Null
Set-OwnerOnly $secDir
Write-SetupFile (Join-Path $gwDir "gateway_public_key_hex") $PubKey
$caEnv = "# P2P_NODE_TLS_CA_FILE="
if ($CaFile -ne "") {
    Write-SetupFile (Join-Path $gwDir "ca.pem") $caPem
    $caEnv = "P2P_NODE_TLS_CA_FILE=/gateway/ca.pem"
}
Write-SetupFile $tokenPath $tokenValue
$tokenValue = ""

$files = @("compose.yml")
if ($Nvidia) { $files += "compose.gpu.yml" }
if ($HostOllama) { $files += "compose.host-ollama.yml" }
foreach ($o in $ExtraOs) {
    $files += "compose.os.$o.yml"
    # The extra pair must wait for ollama-guard, not the bundled ollama that compose.host-ollama.yml turns off.
    if ($HostOllama) { $files += "compose.host-ollama.os.$o.yml" }
}
# SECURITY-WARNING: only the Go node can use the gateway relay. The other languages get the direct layout
# (compose.direct-gateway.yml): their node container joins gateway_egress and can reach this PC's LAN.
# Accepted risk, said out loud here (docs/configuration/peer-node-compose.md).
if ($Lang -ne "go") {
    $files += "compose.direct-gateway.yml"
    foreach ($o in $ExtraOs) { $files += "compose.direct-gateway.os.$o.yml" }
    Write-Warn "the $Lang node cannot use the gateway relay: it connects to the gateway directly, so its container can also reach this PC's LAN. Use -Lang go (the default) to keep it isolated."
}
$files += $ComposeFile
$imageRef = if ($Image -ne "") { $Image } else { "p2p-ai/node:$Lang" }
# The sandbox runner: on only with -Sandbox (deny by default, NIST CM-7).
$sandboxEnv = @("# Sandbox runner off (setup.ps1 -Sandbox turns it on).", "# COMPOSE_PROFILES=sandbox",
    "# P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock", "# SANDBOX_TOOLKIT=", "# P2P_SANDBOX_IMAGE=")
if ($Sandbox -ne "") {
    $toolkit = if ($Sandbox -eq "base") { "" } else { $Sandbox }
    $sandboxRef = if ($SandboxImage -ne "") { $SandboxImage } elseif ($toolkit -ne "") { "p2p-ai/sandbox:$toolkit" } else { "p2p-ai/sandbox:dev" }
    $sandboxEnv = @("# Sandbox runner on (setup.ps1 -Sandbox $Sandbox): runs gateway-signed jobs, no network.",
        "P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock",
        "SANDBOX_TOOLKIT=$toolkit", "P2P_SANDBOX_IMAGE=$sandboxRef")
    # A runner image pinned by digest: tell the runner its digest for the signed toolchain manifest check
    # (docs/features/toolchain-manifests.md). SECURITY: $SandboxImage matched an allow-list above (CWE-93).
    if ($SandboxImage -match '@(sha256:[0-9a-f]{64})\z') { $sandboxEnv += "P2P_SANDBOX_IMAGE_DIGEST=$($Matches[1])" }
}
# The web runner and its egress proxy: on only with -Web (deny by default, NIST CM-7). The limits are this
# volunteer's own (requests per minute, megabytes per day), written out so they are easy to change.
$webEnv = @("# Web runner off (setup.ps1 -Web docs|open turns it on).", "# P2P_NODE_WEB_SOCKET=/run/p2p-web/web.sock",
    "# P2P_EGRESS_MODE=docs")
if ($Web -ne "") {
    $webEnv = @("# Web runner on (setup.ps1 -Web $Web): fetches public pages for gateway-signed web_fetch commands",
        "# through the egress proxy; private and LAN addresses are refused, no port is published.",
        "P2P_NODE_WEB_SOCKET=/run/p2p-web/web.sock", "P2P_EGRESS_MODE=$Web", "P2P_EGRESS_ALLOW_HOSTS=",
        "P2P_EGRESS_BLOCK_HOSTS=", "P2P_EGRESS_RATE_PER_MIN=60", "P2P_EGRESS_MAX_MB_PER_DAY=500")
}
# COMPOSE_PROFILES names every optional part that is on (Compose reads both from the same .env).
$profiles = @()
if ($Sandbox -ne "") { $profiles += "sandbox" }
if ($Web -ne "") { $profiles += "web" }
$profilesEnv = if ($profiles.Count -gt 0) { "COMPOSE_PROFILES=$($profiles -join ',')" } else { "# COMPOSE_PROFILES= (none: setup.ps1 -Sandbox and -Web add sandbox and web)" }
# Several OSes: every pair is its own node with its own name; the primary one gets its suffix too.
$envName = $Name
if ($ExtraOs.Count -gt 0) {
    $envName = "$Name-$PrimarySuffix"
    $sandboxEnv += "# One more node + runner pair per extra OS (compose.os.<os>.yml): own identity, own name."
    foreach ($o in $ExtraOs) { $sandboxEnv += "P2P_NODE_NAME_$($o.ToUpperInvariant())=$Name-$o" }
    # Signed runner images of the extra OSes, with their digests (compose.os.<os>.yml reads both).
    # SECURITY: Get-ReleaseImage only returned allow-listed, digest-pinned references (CWE-93).
    foreach ($e in $relSandboxExtra) {
        $sandboxEnv += "P2P_SANDBOX_IMAGE_$($e.Os)=$($e.Ref)"
        $sandboxEnv += "P2P_SANDBOX_IMAGE_DIGEST_$($e.Os)=sha256:$($e.Ref.Substring($e.Ref.IndexOf('@sha256:') + 8))"
    }
}
$stamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
# Values are allow-listed above (no quote, no newline). P2P_NODE_GPUS may hold spaces, so it is
# single-quoted, which Compose reads literally.
$envBody = @(
    "# Written by deploy/peer-node/setup.ps1 on $stamp. No secret here:",
    "# the enrollment token is in secrets/enroll_token. Every key: docs/configuration/peer-node-compose.md.",
    "COMPOSE_FILE=$($files -join ':')",
    "COMPOSE_PATH_SEPARATOR=:",
    "NODE_LANG=$Lang",
    "P2P_NODE_IMAGE=$imageRef",
    "P2P_NODE_NAME=$envName",
    "P2P_GATEWAY_NODE_URL=$GatewayUrl",
    "P2P_GATEWAY_ID=$GatewayId",
    "P2P_NODE_MODELS=$Models",
    "# Gateway relay: the node's one way out, to this gateway address only (1 = a private address is allowed).",
    "P2P_RELAY_TARGETS=$relayTarget",
    "P2P_RELAY_ALLOW_PRIVATE=$(if ($GatewayOnLan) { '1' } else { '0' })",
    $(if ($egressImage -ne "") { "P2P_EGRESS_IMAGE=$egressImage" } else { "# P2P_EGRESS_IMAGE= (relay image; empty: p2p-ai/egress:dev)" }),
    $caEnv,
    "P2P_NODE_TLS_PIN_SHA256=$Pin",
    "P2P_NODE_CPU_CORES=$CpuCores",
    "P2P_NODE_RAM_GB=$RamGb",
    "P2P_NODE_GPUS='$Gpus'",
    $profilesEnv
) + $sandboxEnv + $webEnv -join "`n"
Write-SetupFile (Join-Path $here ".env") $envBody
Write-Step "Wrote $here\.env, gateway\ and secrets\enroll_token (secrets\ is owner-only)"

if ($NoStart) {
    Write-Step "Files written. Start later with: cd $here; docker compose --profile init run --rm model-init; docker compose up -d --build"
    exit 0
}

# ---- 6. Download the model once, then start.
Push-Location $here
try {
    if ($HostOllama) {
        Write-Step "Host Ollama mode: pull the models on this PC yourself (ollama pull $Models); nothing is downloaded here."
    } else {
        Write-Step "Downloading $Models (first run only; can take a while)"
        & docker compose --profile init run --rm model-init
        if ($LASTEXITCODE -ne 0) { Stop-Setup 5 "model download failed (see the output above)" }
    }
    $services = if ($Sandbox -ne "") { "p2p-node, the gateway relay, ollama and the sandbox runner" } else { "p2p-node, the gateway relay and ollama" }
    if ($Web -ne "") { $services += ", the web runner and its egress proxy" }
    if ($ExtraOs.Count -gt 0) { $services += " ($($ExtraOs.Count) more node + runner pairs, one shared ollama)" }
    if ($Image -ne "" -or $NoBuild) {
        Write-Step "Starting $services (no build)"
        & docker compose up -d --no-build
    } else {
        Write-Step "Building and starting $services"
        & docker compose up -d --build
    }
    if ($LASTEXITCODE -ne 0) { Stop-Setup 5 "docker compose up failed (see the output above)" }

    Write-Step "Waiting for the node to start"
    $state = ""
    for ($i = 0; $i -lt 30; $i++) {
        $line = & docker compose ps --format "{{.Service}} {{.State}}" 2>$null | Where-Object { $_ -like "p2p-node *" }
        if ($line -and ($line -split ' ')[1] -eq "running") { $state = "running"; break }
        Start-Sleep -Seconds 2
    }
    if ($state -ne "running") {
        & docker compose logs --tail 40 p2p-node
        Stop-Setup 5 "p2p-node is not running (log above)"
    }
    # compose up waited for the relay to be healthy (p2p-node depends on it); a stopped relay refused its settings.
    $line = & docker compose ps --format "{{.Service}} {{.State}}" 2>$null | Where-Object { $_ -like "gateway-relay *" }
    if (-not $line -or ($line -split ' ')[1] -ne "running") {
        & docker compose logs --tail 40 gateway-relay
        Stop-Setup 5 "the gateway relay is not running (log above)"
    }
    if ($Sandbox -ne "") {
        # compose up waited for the runner to be healthy (p2p-node depends on it), so a stopped
        # runner here means it refused to start (for example: it found a network interface).
        $line = & docker compose ps --format "{{.Service}} {{.State}}" 2>$null | Where-Object { $_ -like "sandbox *" }
        if (-not $line -or ($line -split ' ')[1] -ne "running") {
            & docker compose logs --tail 40 sandbox
            Stop-Setup 5 "the sandbox runner is not running (log above)"
        }
    }
    if ($Web -ne "") {
        # Like the sandbox: compose up waited for both to be healthy, so a stopped one refused to start
        # (for example: the web runner found a default route, which means it was not confined).
        foreach ($svc in @("egress", "web")) {
            $line = & docker compose ps --format "{{.Service}} {{.State}}" 2>$null | Where-Object { $_ -like "$svc *" }
            if (-not $line -or ($line -split ' ')[1] -ne "running") {
                & docker compose logs --tail 40 $svc
                Stop-Setup 5 "$svc (web runner) is not running (log above)"
            }
        }
    }
    foreach ($o in $ExtraOs) {
        foreach ($svc in @("p2p-node-$o", "sandbox-$o")) {
            $line = & docker compose ps --format "{{.Service}} {{.State}}" 2>$null | Where-Object { $_ -like "$svc *" }
            if (-not $line -or ($line -split ' ')[1] -ne "running") {
                & docker compose logs --tail 40 $svc
                Stop-Setup 5 "$svc is not running (log above)"
            }
        }
    }
} finally { Pop-Location }

Write-Host ""
$via = if ($Lang -eq "go") { " through the gateway relay" } else { " directly (no gateway relay for the $Lang node)" }
Write-Host "Peer node `"$envName`" is running and connecting to $GatewayUrl$via."
Write-Host "  Logs:   cd $here; docker compose logs -f p2p-node"
Write-Host "  Stop:   cd $here; docker compose down          (keeps models and the node identity)"
Write-Host "Tell the gateway operator your node name. If their gateway requires approval, your node"
Write-Host "gets work once they approve it; they will see it as `"$envName-<6 hex>`" in their node list."
if ($Web -ne "") {
    Write-Host "Web runner on (mode $Web). The gateway offers web_fetch only when its operator sets GATEWAY_NET_TOOLS."
    Write-Host "  Limits: P2P_EGRESS_RATE_PER_MIN and P2P_EGRESS_MAX_MB_PER_DAY in $here\.env"
    Write-Host "  Proxy log (host names only): cd $here; docker compose logs egress"
}
exit 0
