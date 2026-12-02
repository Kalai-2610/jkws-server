# JWKS Service API Reference

**Base URL:** `http://localhost:3000` (or your configured deployment domain)

## Rate Limits

| Scope | Endpoints | Limit |
| :--- | :--- | :--- |
| **General** | All routes (`GET /health`, `GET /.well-known/jwks.json`) | `100` requests / 15 minutes per IP |
| **Token Operations** | `POST /token`, `POST /verify` | `30` requests / minute per IP |
| **Admin Operations** | `POST /admin/rotate`, `GET /admin/hs-secret` | `5` requests / hour per IP |

---

## 1. Health Check

Checks whether the service is running and healthy.

- **Method:** `GET`
- **Path:** `/health`
- **Auth Required:** None

### Example Request
```bash
curl -i http://localhost:3000/health
```

### Response (`200 OK`)
```json
{
  "status": "ok"
}
```

---

## 2. Get Public JWKS

Returns active and retiring public keys (`ES256` and `RS256` only) in standard RFC 7517 JWKS format. `HS256` secrets are strictly excluded.

- **Method:** `GET`
- **Path:** `/.well-known/jwks.json`
- **Auth Required:** None
- **Caching:** `Cache-Control: public, max-age=300`

### Example Request
```bash
curl http://localhost:3000/.well-known/jwks.json
```

### Response (`200 OK`)
```json
{
  "keys": [
    {
      "kty": "EC",
      "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
      "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
      "crv": "P-256",
      "kid": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
      "alg": "ES256",
      "use": "sig"
    },
    {
      "kty": "RSA",
      "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx...",
      "e": "AQAB",
      "kid": "k2f9x8a1-3b4c-5d6e-7f8a-9b0c1d2e3f4a",
      "alg": "RS256",
      "use": "sig"
    }
  ]
}
```

---

## 3. Issue Signed JWT

Generates and signs a new JWT using the currently active key for the requested algorithm.

- **Method:** `POST`
- **Path:** `/token`
- **Auth Required:** None (protect behind internal network/API gateway in production)
- **Headers:** `Content-Type: application/json`

### Request Body Parameters

| Field | Type | Required | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `sub` | `string` | **Yes** | — | Subject identifier (e.g., user ID). |
| `alg` | `string` | No | — | Signing algorithm: `"ES256"`, `"RS256"`, or `"HS256"`. |
| `aud` | `string \| string[]` | No | — | Target audience(s) for the token. |
| `expiresIn` | `integer` | No | `15` | Token lifetime in minutes (`1` to `1440`). |
| `notBeforeIn` | `integer` | No | `0` | Delay in minutes before token becomes valid (`nbf`, `0` to `1440`). |
| `claims` | `object` | No | `{}` | Custom payload claims. Reserved claims (`iss`, `aud`, `exp`, `iat`, `nbf`, `sub`, `jti`) are automatically stripped. |

### Example Request
```bash
curl -X POST http://localhost:3000/token \
  -H "Content-Type: application/json" \
  -d '{
    "alg": "ES256",
    "sub": "user_42",
    "aud": "orders-service",
    "expiresIn": 30,
    "notBeforeIn": 0,
    "claims": {
      "role": "admin",
      "org": "acme"
    }
  }'
```

### Response (`200 OK`)
```json
{
  "alg": "ES256",
  "kid": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
  "aud": "orders-service",
  "notBeforeInMins": 0,
  "expiresInMins": 30,
  "token": "eyJhbGciOiJFUzI1NiIsImtpZCI6Ik56YkxzWGg4dURDY2QtNk1Od1hGNFdfN25vV1hGWkFmSGt4WnNSR0M5WHMifQ..."
}
```

### Error Responses
- `400 Bad Request`: Missing `sub`, unsupported `alg`, invalid `aud`, non-object `claims`, or out-of-range `expiresIn`/`notBeforeIn`.

---

## 4. Verify JWT

Validates a JWT's signature, expiration (`exp`), activation time (`nbf`), issuer (`iss`), and audience (`aud`) against active and retiring keys.

- **Method:** `POST`
- **Path:** `/verify`
- **Auth Required:** None
- **Headers:** `Content-Type: application/json`

### Request Body Parameters

| Field | Type | Required | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `token` | `string` | **Yes** | — | The JWT string to verify. |
| `aud` | `string \| string[]` | No | `.env` `AUDIENCE` | Expected audience claim to validate against. |

### Example Request
```bash
curl -X POST http://localhost:3000/verify \
  -H "Content-Type: application/json" \
  -d '{
    "token": "eyJhbGciOiJFUzI1NiIsImtpZCI6Ik56YkxzWGg4...",
    "aud": "orders-service"
  }'
```

### Response (`200 OK`)
```json
{
  "valid": true,
  "payload": {
    "role": "admin",
    "org": "acme",
    "sub": "user_42",
    "iss": "https://auth.yourdomain.com",
    "aud": "orders-service",
    "iat": 1735689600,
    "nbf": 1735689600,
    "exp": 1735691400
  }
}
```

### Error Responses
- `400 Bad Request`: Missing `token`.
- `401 Unauthorized`: Invalid signature, expired token, future `nbf`, mismatched `aud`/`iss`, or unknown/retired `kid`.

---

## 5. Rotate Signing Keys (Admin)

Marks all current active keys (`ES256`, `RS256`, `HS256`) as `retiring` (valid for a 24-hour + 1-minute grace buffer) and generates new active signing keys.

- **Method:** `POST`
- **Path:** `/admin/rotate`
- **Auth Required:** `x-admin-secret` header matching `.env` `ADMIN_SECRET`

### Example Request
```bash
curl -X POST http://localhost:3000/admin/rotate \
  -H "x-admin-secret: change-this-to-a-long-random-string"
```

### Response (`200 OK`)
```json
{
  "message": "Keys rotated successfully"
}
```

### Error Responses
- `403 Forbidden`: Missing or invalid `x-admin-secret` header.

---

## 6. Get HS256 Secrets (Admin)

Retrieves active and retiring `HS256` symmetric secrets for trusted internal microservices.

- **Method:** `GET`
- **Path:** `/admin/hs-secret`
- **Auth Required:** `x-admin-secret` header matching `.env` `ADMIN_SECRET`
- **Caching:** `Cache-Control: no-store`

### Example Request
```bash
curl http://localhost:3000/admin/hs-secret \
  -H "x-admin-secret: change-this-to-a-long-random-string"
```

### Response (`200 OK`)
```json
{
  "keys": [
    {
      "kid": "9xK2mP7vL1qR8tW4yN6zB3cF5hJ0dG9sA2eU4iO8pQ1",
      "alg": "HS256",
      "status": "active",
      "expiresAt": null,
      "secret": "a8f5f167f44f4964e6c998dee827110c84b2e19c3d4f5a6b7c8d9e0f1a2b3c4d",
      "jwk": {
        "kty": "oct",
        "k": "a8f5f167f44f4964e6c998dee827110c84b2e19c3d4f5a6b7c8d9e0f1a2b3c4d"
      }
    }
  ]
}
```

### Error Responses
- `403 Forbidden`: Missing or invalid `x-admin-secret` header.
