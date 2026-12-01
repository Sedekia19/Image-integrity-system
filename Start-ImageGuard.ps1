param([int]$Port = 8765)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

# A user's terminal can resolve `python` to a different installation than Codex.
# Select an interpreter with the API dependencies instead of trusting PATH.
$pythonCandidates = @(
    (Join-Path $PSScriptRoot '.venv/Scripts/python.exe'),
    (Join-Path $env:LOCALAPPDATA 'Python/pythoncore-3.14-64/python.exe')
)
$pythonCandidates += @(Get-Command python -CommandType Application -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
foreach ($installRoot in @(
    (Join-Path $env:LOCALAPPDATA 'Python'),
    (Join-Path $env:LOCALAPPDATA 'Programs/Python')
)) {
    if (Test-Path -LiteralPath $installRoot) {
        $pythonCandidates += @(Get-ChildItem -LiteralPath $installRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'python.exe' })
    }
}
$imageGuardPython = $null
foreach ($candidate in ($pythonCandidates | Select-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
    try {
        & $candidate -c "import importlib.util,sys; sys.exit(0 if all(importlib.util.find_spec(name) is not None for name in ('uvicorn','fastapi','cryptography')) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) {
            $imageGuardPython = $candidate
            break
        }
    } catch { continue }
}
if (-not $imageGuardPython) {
    throw 'No Python installation with ImageGuard dependencies was found. Create .venv and run .venv\Scripts\python.exe -m pip install -r requirements.txt.'
}

if (-not (Test-Path -LiteralPath "$PSScriptRoot/dist/index.html")) {
    Write-Host 'Building ImageGuard dashboard...'
    & npm.cmd install
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }
    & npm.cmd run build
    if ($LASTEXITCODE -ne 0) { throw 'Dashboard build failed.' }
}
Write-Host "ImageGuard is starting at http://127.0.0.1:$Port" -ForegroundColor Green
Write-Host "Using Python: $imageGuardPython"
Write-Host 'Keep this terminal open. Press Ctrl+C to stop.'
& $imageGuardPython -m uvicorn backend.app:app --host 127.0.0.1 --port $Port
