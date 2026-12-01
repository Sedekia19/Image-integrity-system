"""Launch ImageGuard with an installed, dependency-ready Python interpreter."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent

def find_python():
    local = Path(os.environ.get('LOCALAPPDATA', str(Path.home()/'AppData'/'Local')))
    candidates = [ROOT/'.venv'/'Scripts'/'python.exe', ROOT/'.venv'/'bin'/'python', local/'Python'/'pythoncore-3.14-64'/'python.exe', Path(sys.executable)]
    for folder in (local/'Python', local/'Programs'/'Python'):
        if folder.is_dir(): candidates.extend(sorted(folder.glob('*/python.exe')))
    for name in ('python3', 'python'):
        executable = shutil.which(name)
        if executable: candidates.append(Path(executable))
    seen = set()
    for candidate in candidates:
        if not candidate.is_file() or candidate in seen: continue
        seen.add(candidate)
        try:
            probe = subprocess.run([str(candidate), '-c', 'import uvicorn, fastapi, cryptography'], capture_output=True, timeout=15)
            if probe.returncode == 0: return candidate
        except (OSError, subprocess.TimeoutExpired): continue
    raise RuntimeError('No Python with ImageGuard dependencies was found. Create .venv and install requirements.txt into it.')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--check', action='store_true', help='Check dependencies without starting a server.')
    args = parser.parse_args()
    if not 1 <= args.port <= 65535: parser.error('Port must be between 1 and 65535.')
    try:
        executable = find_python()
        if not (ROOT/'dist'/'index.html').is_file(): raise RuntimeError('Built dashboard missing. Run npm install and npm run build in the ImageGuard folder.')
        print(f'Using Python: {executable}', flush=True)
        if args.check:
            print('ImageGuard dependencies and built dashboard are ready.')
            return 0
        print(f'ImageGuard: http://127.0.0.1:{args.port}\nKeep this terminal open. Press Ctrl+C to stop.', flush=True)
        return subprocess.call([str(executable), '-m', 'uvicorn', 'backend.app:app', '--host', '127.0.0.1', '--port', str(args.port)], cwd=ROOT)
    except KeyboardInterrupt: return 0
    except RuntimeError as exc:
        print(f'ImageGuard could not start: {exc}', file=sys.stderr)
        return 1

if __name__ == '__main__':
    raise SystemExit(main())
