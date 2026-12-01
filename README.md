# ImageGuard

A working local digital image security and forensics laboratory: React dashboard, FastAPI API, SQLite records, file storage, SHA-256 fingerprints and Ed25519 signed references.

## Run on this Windows machine

The dashboard is already built. In PowerShell:

```powershell
cd C:\Users\UNIVERSAL\Documents\ImageGuard
python launch.py
```

Open **http://127.0.0.1:8765**. Create the first administrator account with a password of at least 10 characters. On the overview, select **Load sample images** for four generated illustration samples and real verification records, or register your own PNG, JPEG or WebP image.

You can also double-click `Start-ImageGuard.cmd`. The Python launcher works when PowerShell scripts are disabled. To use the installed Python 3.14 directly:

```powershell
& "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\python.exe" -m uvicorn backend.app:app --host 127.0.0.1 --port 8765
```

The launcher detects a Python interpreter with FastAPI, Uvicorn and cryptography installed; this avoids a different terminal PATH selecting Python 3.15 without those packages. This machine uses its preinstalled Python 3.14 API dependencies and bundled Pillow image interpreter automatically. The frontend dependency directory reuses the existing local portfolio dependencies through a junction; the built dashboard runs independently of those dependencies.

## Install on another machine

Python 3.12+ and Node.js 22.12+ are required for development.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
npm install
npm run build
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8765
```

For frontend development, run the API and `npm run dev` in separate terminals. Vite proxies `/api` to port 8765. Use the built dashboard for security and final verification; its strict Content Security Policy intentionally does not enable the Vite hot-reload WebSocket.

## Lab workflow

1. **Register image:** decode and validate an original, calculate SHA-256, extract metadata and sign a canonical manifest including the reference ID, filename, fingerprint, metadata and timestamp.
2. **Attack laboratory:** select a reference and simulate pixel manipulation, metadata changes, replacement, JPEG recompression, header corruption, format conversion or disposable reference manipulation. Save/download an independent working copy.
3. **Verification centre:** select a working copy, uploaded file or original baseline. Validate decoding, reference signature, original storage hash, submitted file hash, decoded RGBA pixels and extracted metadata. Inspect a pixel difference map.
4. **Reports:** inspect saved evidence and download JSON reports. The repository shows the latest conclusive/invalid result per image, while reports retain each verification. Dashboard chart counts are real stored events, not mock data. Sample illustrations are explicitly generated examples.
5. **Lab settings:** create attacker, defender or administrator accounts. Attacker accounts can read originals and create attack copies; defender accounts register and verify; administrators have both permissions and user creation.

## Classification

| Result | Meaning |
| --- | --- |
| Authentic | Exact submitted file hash matches a signed reference and the stored original passes its hash check. |
| Tampered | Valid image, trusted reference, differing exact file hash. This includes benign re-encoding; it does not establish malicious intent. |
| Invalid image | Raw bytes are hashed, but decoding/format validation fails. |
| Unknown image | Valid image but the submitted reference ID is not registered. Available through the API; the UI selects existing references. |
| Untrusted reference | Reference signature fails or stored original bytes differ from the signed hash. |

Metadata-only PNG edits preserve decoded pixels. JPEG metadata edits insert a COM segment without re-encoding pixels. Recompression and conversion may affect metadata as well as pixels. Comparison reports observations and does not claim to infer which attack caused them. Only PNG, JPEG and WebP are supported; animation frames beyond the initial decoded image are not compared. A differing raw file hash still catches file-byte changes.

## Storage and trust boundaries

Runtime data is in `data/`: `imageguard.sqlite3`, `originals/`, `copies/` and `keys/signing.pem`. Back these up together. Never expose that directory via a web server or copy the private key to an attacker machine. The public key appears in Lab settings. Sessions use hashed random tokens, HttpOnly SameSite cookies and 8-hour expiry; passwords use salted scrypt. The API checks roles and mutation origins. Login attempts are limited in memory per client address.

The local application enforces logical API boundaries. The trusted image worker receives bytes and parameters rather than caller-supplied paths, but it is **not an OS sandbox**. Private key storage is local PEM protected by the Windows account/directory permissions, rather than an HSM or separate signing service. SQLite audit records are application-level records, not an externally anchored tamper-proof audit chain. The system is a teaching lab and has not been independently security audited.

For the Kali/Windows lab, keep originals, the database and signing key on Windows. Use a host-only network, distinct attacker credentials, a restricted Windows firewall rule for the lab subnet and the actual host-only interface address. If exposing beyond loopback, deploy behind HTTPS and configure `IMAGEGUARD_HTTPS=1` so session cookies are secure. Add the exact approved frontend origin in the origin check only if using a separate frontend host. Do not expose the first-account setup endpoint to an untrusted network. OS accounts, filesystem ACLs, firewall configuration and VM provisioning remain deployment tasks.

## API and tests

Interactive API documentation: `http://127.0.0.1:8765/docs` (Swagger UI requires its CDN assets). Endpoints live under `/api`: session/setup/login/logout, users, images, attacks, verify, reports, audit, overview and seed. File submissions use JSON with `filename` and strict base64 `data`. Upload limit: 12 MB; decode limit: 16 megapixels; image operations have a subprocess timeout and two-worker concurrency bound.

```powershell
python -m pytest -q
```

Tests use a separate temporary data directory and cover signed registration, exact-match verification, each attack class, untouched originals, invalid/unknown files, changed references and stored originals, role enforcement, origin protection, report downloads and audit events. Set `IMAGEGUARD_DATA` to choose a separate runtime data directory. Set `IMAGEGUARD_IMAGE_PYTHON` if Pillow is provided by a separate interpreter.

The production dashboard build and automated integration tests were verified in this environment. Browser visual QA could not be completed because both browser-control services were unavailable.
