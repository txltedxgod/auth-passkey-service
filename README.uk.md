# auth-passkey-service

[English](README.md) · [Українська](README.uk.md)

Мікросервіс безпарольної автентифікації WebAuthn / FIDO2 на **FastAPI** із власним декодером CBOR/COSE (RFC 8949) та перевіркою підписів `ES256` і `EdDSA`.

---

## Ендпоїнти та межі реалізації

- `/health` — перевірка стану
- `POST /api/v1/auth/register-challenge`, `POST /api/v1/auth/register/begin`, `POST /api/v1/auth/register/finish`
- `POST /api/v1/auth/login/begin`, `POST /api/v1/auth/login/finish`
- `GET /api/v1/credentials/{username}`, `DELETE /api/v1/credentials/{credential_id}`

> **Примітка**: Облікові дані та challenge зберігаються in-memory; перевірка підписів атестації повністю реалізована для формату `packed` (`fido-u2f` і `apple` розбирають сертифікати `x5c`).

## Швидкий старт

```bash
pip install -r requirements.txt
uvicorn passkey.api:app --host 0.0.0.0 --port 8000
```

## Тестування та лінтинг

```bash
ruff check .
pytest -v tests/
```

## Ліцензія

[MIT](LICENSE)
