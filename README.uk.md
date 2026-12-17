# auth-passkey-service

[English](README.md) · [Українська](README.uk.md)

[![CI](https://github.com/txltedxgod/auth-passkey-service/actions/workflows/ci.yml/badge.svg)](https://github.com/txltedxgod/auth-passkey-service/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-3DA639.svg)

Мікросервіс безпарольної автентифікації WebAuthn / FIDO2 на **FastAPI** із власним декодером CBOR/COSE (RFC 8949) та перевіркою підписів `ES256` і `EdDSA`.

## Ключові особливості

- **Чітка структура на Python** — основні компоненти зосереджені в `.ruff_cache/ (0.17.5, CACHEDIR.TAG)`.
- **Автоматична перевірка** — локальні тести та GitHub Actions CI.
- **HTTP API** — надає `8` маршрутів, зокрема `GET /health`.

---

## Архітектура

```mermaid
flowchart LR
    CLI[Клієнт / HTTP] --> API[FastAPI / Точка входу]
    API --> SVC[Основна логіка та сховище]
```

## Структура проєкту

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

## Швидкий старт

```bash
pip install -r requirements.txt
uvicorn passkey.api:app --host 0.0.0.0 --port 8000
```

### Docker Compose

```bash
docker compose up --build
```

## Ендпоїнти API

- `GET /health`
- `POST /api/v1/auth/register-challenge`
- `POST /api/v1/auth/register/begin`
- `POST /api/v1/auth/register/finish`
- `POST /api/v1/auth/login/begin`
- `POST /api/v1/auth/login/finish`
- `GET /api/v1/credentials/{username}`
- `DELETE /api/v1/credentials/{credential_id}`

## Тестування

```bash
ruff check .
pytest -v tests/
```

## Ліцензія

[MIT](LICENSE)
