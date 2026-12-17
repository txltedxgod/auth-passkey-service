# auth-passkey-service

[English](README.md) · [Українська](README.uk.md)

[![CI](https://github.com/txltedxgod/auth-passkey-service/actions/workflows/ci.yml/badge.svg)](https://github.com/txltedxgod/auth-passkey-service/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-3DA639.svg)

Passwordless WebAuthn / FIDO2 authentication microservice in Python 3.11+ implementing RFC 8949 CBOR & COSE decoding, cryptographic signature verification (`ES256` P-256 & `EdDSA` Ed25519), single-use challenge protection, and anti-cloning `signCount` enforcement.

## Highlights

- **Focused Python codebase** — structured around `.ruff_cache/ (0.17.5, CACHEDIR.TAG)`.
- **Automated verification** — includes local checks and GitHub Actions CI.
- **HTTP API** — exposes `8` documented route(s) including `GET /health`.

---

## Architecture

```mermaid
flowchart LR
    CLI[Client / HTTP] --> API[FastAPI / App Entrypoint]
    API --> SVC[Core Logic & Storage]
```

## Project layout

```text
.ruff_cache/ (0.17.5, CACHEDIR.TAG)
CONTRIBUTING.md
Dockerfile
Makefile
SECURITY.md
app/ (__init__.py, fido)
assets/ (demo.gif, demo.mp4)
docker-compose.yml
passkey/ (__init__.py, api.py, cbor.py, schemas.py...)
pyproject.toml
requirements.txt
tests/ (test_passkey.py)
```

## Quick start

```bash
pip install -r requirements.txt
uvicorn passkey.api:app --host 0.0.0.0 --port 8000
```

### Docker Compose

```bash
docker compose up --build
```

## API endpoints

- `GET /health`
- `POST /api/v1/auth/register-challenge`
- `POST /api/v1/auth/register/begin`
- `POST /api/v1/auth/register/finish`
- `POST /api/v1/auth/login/begin`
- `POST /api/v1/auth/login/finish`
- `GET /api/v1/credentials/{username}`
- `DELETE /api/v1/credentials/{credential_id}`

## Testing

```bash
ruff check .
pytest -v tests/
```

## License

[MIT](LICENSE)
