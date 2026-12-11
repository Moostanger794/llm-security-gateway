[CmdletBinding()]
param([switch]$UiOnly)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $Root '.venv\Scripts\python.exe'
$Backend = $null
$PreviousEnv = @{}

if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) {
    throw 'Create the Python 3.12+ environment first: python -m venv .venv'
}

Push-Location -LiteralPath $Root
try {
    $CheckDeps = "from importlib.util import find_spec; import sys; sys.exit(not all(find_spec(name) for name in ('streamlit', 'plotly', 'httpx', 'uvicorn', 'ai_security_gateway')))"
    & $Python -c $CheckDeps
    if ($LASTEXITCODE -ne 0) {
        throw 'Install dependencies: .\.venv\Scripts\python.exe -m pip install -e ".[dashboard]"'
    }

    $CheckApi = @'
from ai_security_gateway.dashboard.backend import DashboardError, GatewayClient
try:
    GatewayClient().health()
except DashboardError:
    raise SystemExit(1) from None
'@
    foreach ($Name in 'ENABLE_LLM_ANALYSIS', 'ALLOW_EXTERNAL_LLM') {
        $PreviousEnv[$Name] = [Environment]::GetEnvironmentVariable($Name, 'Process')
        [Environment]::SetEnvironmentVariable($Name, 'false', 'Process')
    }
    if (-not $UiOnly) {
        $Probe = [System.Net.Sockets.TcpClient]::new()
        try {
            $Probe.Connect('127.0.0.1', 8000)
        } catch [System.Net.Sockets.SocketException] {
            # Connection refused when the port is free.
        } finally {
            $PortInUse = $Probe.Connected
            $Probe.Dispose()
        }
        if ($PortInUse) {
            throw 'Port 8000 is occupied. Stop the other process or use -UiOnly for an existing gateway.'
        }
        $ArgsApi = '-m', 'uvicorn', 'ai_security_gateway.main:app', '--host', '127.0.0.1',
            '--port', '8000', '--no-access-log'
        $Backend = Start-Process -FilePath $Python -WindowStyle Hidden -PassThru -WorkingDirectory $Root -ArgumentList $ArgsApi
    }

    $Ready = $false
    for ($Attempt = 0; $Attempt -lt 12; $Attempt++) {
        & $Python -c $CheckApi
        if ($LASTEXITCODE -eq 0) {
            $Ready = $true
            break
        }
        if ($Backend -and $Backend.HasExited) { break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $Ready) {
        if (-not $UiOnly) { throw 'FastAPI did not start in RULES mode. See docs/dashboard.md.' }
        Write-Warning 'FastAPI is unavailable. The UI can still show the archive and local checks.'
    }

    Write-Host 'AI Security Gateway dashboard: http://127.0.0.1:8501'
    $ArgsUi = '-m', 'streamlit', 'run', 'src/ai_security_gateway/dashboard/app.py',
        '--server.address', '127.0.0.1', '--server.port', '8501', '--server.headless', 'true',
        '--browser.gatherUsageStats', 'false'
    & $Python @ArgsUi
    if ($LASTEXITCODE -ne 0) { throw 'Streamlit exited with an error.' }
} finally {
    if ($Backend -and -not $Backend.HasExited) { Stop-Process -InputObject $Backend }
    foreach ($Name in $PreviousEnv.Keys) {
        [Environment]::SetEnvironmentVariable($Name, $PreviousEnv[$Name], 'Process')
    }
    Pop-Location
}
