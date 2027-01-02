# Runs the real test command of every maintained component (Windows).
# Usage: scripts\test-all.ps1 [-E2e]   (-E2e also runs the gateway x node matrix; needs Ollama + a pulled model)
# SECURITY: no network listeners are opened unless -E2e is given; -E2e binds 127.0.0.1 only.
# The legacy p2p-ai-model-network gateway (never compiled) was removed on 2026-11-08;
# P2P-AI-Gateways\Go replaces it.
# PRC-H-01: skip-gate (PRC-E-09). Each Go/Python suite writes a machine-readable report as it runs (from the
# SAME invocation, not a second run), and after every suite passes this script runs scripts/check_required_tests.py
# over those reports and scripts/required-tests.txt: a required test that was skipped, missing or failed stops
# the run with exit 1 even though every suite passed. GitHub gating stays PRC-A-25 (this is the local gate).
param([switch]$E2e)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$winLibBin = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin"
$env:Path += ";" + [Environment]::GetEnvironmentVariable("Path", "Machine") +
    ";" + [Environment]::GetEnvironmentVariable("Path", "User") +
    ";$env:USERPROFILE\.cargo\bin"
if (Test-Path $winLibBin) { $env:Path += ";$winLibBin" }

# Three required tests draw the tray and app icons and are skipped without Pillow; the gate at the end then refuses the
# whole run. Say so now, not after an hour (an outdated machine lost whole runs to this until 2026-12-26).
# SECURITY: nothing is installed here; the command names the hash-pinned file (CWE-494).
# find_spec prints nothing on stderr, which Windows PowerShell 5.1 would turn into an error of its own.
& python -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('PIL') else 1)"
if ($LASTEXITCODE -ne 0) {
    throw "test-all needs Pillow in the Python it uses. Install it with: python -m pip install --require-hashes -r P2P-AI-Nodes/Python/requirements-gui.txt"
}

# Reports for the skip gate: a temp dir, removed when the script ends.
$reportDir = Join-Path ([System.IO.Path]::GetTempPath()) ("p2p-ai-reports-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $reportDir | Out-Null

function Step($name, $dir, [scriptblock]$cmd) {
    Write-Host "==> $name"
    Push-Location (Join-Path $root $dir)
    try { & $cmd; if ($LASTEXITCODE -ne 0) { throw "FAILED: $name" } }
    finally { Pop-Location }
}

# RunGoReport <report-file> <dir>: run `go test -json ./...` once, writing the JSON stream to <report-file>
# (same run the exit code reflects). Non-zero -> throw, so set -e/$ErrorActionPreference stops the run.
function RunGoReport($report, $dir) {
    Push-Location (Join-Path $root $dir)
    try {
        # Only stdout (the JSON stream) goes to the report; stderr ("go: downloading ..." notices) goes to its own
        # file so the skip gate can parse the report (a mixed stream failed the gate on 2026-12-18).
        # Start-Process binds stdout/stderr straight to file handles so PowerShell 5.1 does not re-encode UTF-8
        # JSON lines as UTF-16LE (which failed check_required_tests.py under local-ci/test-all).
        $stderrPath = "$report.stderr"
        $goExe = (Get-Command go -CommandType Application | Select-Object -First 1).Source
        $proc = Start-Process -FilePath $goExe -ArgumentList @("test", "-timeout", "15m", "-json", "./...") -WorkingDirectory (Get-Location).Path -NoNewWindow -Wait -PassThru -RedirectStandardOutput $report -RedirectStandardError $stderrPath
        $global:LASTEXITCODE = $proc.ExitCode
        if ($proc.ExitCode -ne 0) {
            Get-Content $stderrPath -Tail 40 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
            $failedTests = Select-String -Path $report -Pattern '"Action":"fail"' | ForEach-Object {
                if ($_.Line -match '"Test":"([^"]+)"') { $Matches[1] }
            } | Sort-Object -Unique
            foreach ($ft in $failedTests) {
                Write-Host "=== FAIL OUTPUT: $ft ==="
                Select-String -Path $report -Pattern ('"Test":"' + [regex]::Escape($ft) + '"') | Select-Object -Last 30 | ForEach-Object { Write-Host $_.Line }
            }
            if (-not $failedTests) {
                Select-String -Path $report -Pattern '"Action":"fail"|FAIL:|panic:' | Select-Object -Last 40 | ForEach-Object { Write-Host $_.Line }
            }
            throw "go test failed in $dir (see $report)"
        }
        $passed = (Select-String -Path $report -Pattern '"Action":"pass"' -SimpleMatch).Count
        Write-Host "    ($passed test actions passed, 0 failures)"
    } finally { Pop-Location }
}

# RunPyReport <report-file> <dir>: run pytest once with a JUnit report; non-zero throws.
function RunPyReport($report, $dir) {
    Push-Location (Join-Path $root $dir)
    try {
        & python -m pytest -q --junitxml $report
        if ($LASTEXITCODE -ne 0) { throw "pytest failed in $dir (see $report)" }
    } finally { Pop-Location }
}

# Go modules that feed the gate write a skip-gate report from the same run; their exit codes still gate the run.
RunGoReport (Join-Path $reportDir "gateways-go.json") "P2P-AI-Gateways\Go"
# The Go gateway is the only gateway (ADR-031); the Python, TypeScript and Rust gateways and NodeBridge were removed.
# Its TypeScript core lives on as a library of the decentralized gateway (decentralized\gateway-core).
Step "Gateway core TS (decentralized)" "decentralized\gateway-core" { npm ci; if ($LASTEXITCODE -eq 0) { npm test } }
# The gateway contract checked on 127.0.0.1 with a mock node (docs/commands/gateway-conformance.md).
Step "Gateway conformance" "P2P-AI-Gateways\conformance" { python -m unittest test_run.py; if ($LASTEXITCODE -eq 0) { python run.py --gateway 'go,dts' } }
# Deterministic node tests: do not probe the host GPU (NVIDIA/AMD/WMI); mocked nvidia-smi/rocm-smi/WMI output is tested.
$env:P2P_NODE_GPU_PROBE = "0"
RunGoReport (Join-Path $reportDir "node-go.json") "P2P-AI-Nodes\Go"
# Go client library and the p2pai CLI (docs/features/client-sdk-go.md); fake gateways on 127.0.0.1 only.
RunGoReport (Join-Path $reportDir "clients-go.json") "P2P-AI-Clients\Go"
Step "Clients TS"     "P2P-AI-Clients\TypeScript" { npm ci; if ($LASTEXITCODE -eq 0) { npm test } }
Step "Clients Python" "P2P-AI-Clients\Python"  { python -m unittest discover -s tests }
Step "Node Rust"      "P2P-AI-Nodes\Rust"      { cargo test }
# PRC-H-01: the Node Python suite writes a JUnit report from the same run.
RunPyReport (Join-Path $reportDir "node-python.xml") "P2P-AI-Nodes\Python"
Step "Node TS"        "P2P-AI-Nodes\TypeScript" { npm ci; if ($LASTEXITCODE -eq 0) { npm test } }
Step "Node C++"       "P2P-AI-Nodes\CPP"       {
    cmake -S . -B build -G Ninja; if ($LASTEXITCODE -eq 0) { cmake --build build }
    if ($LASTEXITCODE -eq 0) { ctest --test-dir build --output-on-failure } }
# CMake is the supported runtime build on Windows/MinGW (the Makefile needs OpenSSL headers).
Step "Runtime C++"    "P2P-AI-Distributed\CPP" {
    cmake -S . -B build-ci -G Ninja; if ($LASTEXITCODE -eq 0) { cmake --build build-ci }
    if ($LASTEXITCODE -eq 0) { ctest --test-dir build-ci --output-on-failure } }
Step "Web"            "P2P-AI-Web\TypeScript" {
    npm ci; if ($LASTEXITCODE -eq 0) { npm run typecheck }
    if ($LASTEXITCODE -eq 0) { npm run lint }
    if ($LASTEXITCODE -eq 0) { npm test }
    if ($LASTEXITCODE -eq 0) { npm run build } }

# PRC-H-01: the skip gate. Feed every captured report to the checker with the required list; a required test
# that was skipped, missing or failed -> exit 1 -> throw, so the run fails.
Write-Host "==> Required-tests gate (skip gate, PRC-E-09)"
$gateArgs = @("--required", (Join-Path $root "scripts\required-tests.txt"))
# Only the reports themselves (*.json, *.xml), as test-all.sh does: the "<report>.stderr" side files hold go's
# console notices and are often empty, and the gate refuses an empty report (exit 2), which failed windows-latest
# on 2026-12-19 (69cefdc4). SECURITY: the gate still fails closed on any unreadable or empty real report (CWE-754).
Get-ChildItem -Path $reportDir -File |
    Where-Object { $_.Extension -in @(".json", ".xml") } |
    ForEach-Object { $gateArgs += @("--report", $_.FullName) }
& python -I (Join-Path $root "scripts\check_required_tests.py") @gateArgs
if ($LASTEXITCODE -ne 0) { throw "Gate failed: a required test was skipped, missing or failed (PRC-E-09)." }

if ($E2e) {
    Write-Host "==> E2E matrix"
    & powershell -NoProfile -File (Join-Path $PSScriptRoot "e2e-matrix.ps1")
    if ($LASTEXITCODE -ne 0) { throw "FAILED: e2e matrix" }
    # TODO: the tier + web live run (e2e-tiers.ps1) needed NodeBridge's fake hardware profiles and was removed
    # with it (ADR-031); a Go node-port version is a follow-up (docs/MASTER-TODO.md).
}
Remove-Item -Path $reportDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "All component tests passed."
