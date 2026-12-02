# Production JWKS & JWT Authentication Service

A lightweight, production-ready Node.js service for issuing, verifying, and rotating JSON Web Keys (JWKS) and JSON Web Tokens (JWT) across **ES256**, **RS256**, and **HS256** algorithms.

## Features

- **Multi-Algorithm Support**: Sign and verify tokens using asymmetric (`ES256`, `RS256`) and symmetric (`HS256`) algorithms.
- **Standard JWKS Endpoint**: Publishes active and retiring public keys (`ES256` & `RS256`) with RFC 7638 JWK thumbprint Key IDs (`kid`) at `/.well-known/jwks.json`.
- **Zero-Downtime Key Rotation**: Rotates signing keys while keeping previous keys valid during a configurable grace period so existing tokens do not break.
- **Persistent Key Storage**: Saves keys to disk (`keys.json` or mounted Docker volume) so active sessions survive restarts.
- **Flexible Token Issuance**: Supports dynamic audiences (`aud`), custom claims (with reserved claim protection), delayed activation (`notBeforeIn`), and custom expiration (`expiresIn` in minutes).
- **Security Hardened**: Built-in `helmet`, `cors`, tiered `express-rate-limit` rules, `no-store` headers on secret endpoints, and non-root Docker execution.

---

## Project Structure

```text
.
├── server.js                           # Express server, routes, rate limiters, and error handling
├── keys.js                             # Key generation, persistence, rotation, and cleanup logic
├── package.json                        # Dependencies and ES module configuration
├── .env                                # Environment variables (not committed to Git)
├── Dockerfile                          # Production multi-layer non-root container image
├── docker-compose.yml                  # Compose setup with persistent key storage volume
├── README.md                           # Project overview and setup guide
└── ENDPOINTS.md                        # Detailed API reference and examples
```

---

## Quick Start (Local Development)

### 1. Prerequisites
- **Node.js** v20+ (v22 LTS recommended)
- **npm**

### 2. Install Dependencies
```bash
npm install
```

### 3. Configure Environment Variables
Create a `.env` file in the root directory:

```env
PORT=3000
ISSUER=https://auth.yourdomain.com
ADMIN_SECRET=change-this-to-a-long-random-string
KEY_FILE=./keys.json
```

> **Security Note:** Never commit `.env` or `keys.json` to version control. Ensure both are listed in your `.gitignore`.

### 4. Start the Server
```bash
node server.js
```

The service will generate initial keys on first boot and start listening on `http://localhost:3000`.

---

## Running with Docker (Production)

The included `Dockerfile` runs the application as a non-root `node` user and persists `keys.json` inside a named Docker volume (`jwks_keys`).

### Build and Start
```bash
docker compose up -d --build
```

### Check Status and Logs
```bash
docker compose ps
docker compose logs -f
```

---

## Architecture & Verification Flow

1. **Asymmetric Verification (`ES256` / `RS256` - Recommended for Microservices):**
   - Client services fetch public keys once from `GET /.well-known/jwks.json` and cache them in memory.
   - Incoming requests are verified locally using the token's `kid` header without making per-request network calls to this service.
2. **Symmetric Verification (`HS256` - Trusted Internal Services):**
   - `HS256` secrets are **never** exposed on `/.well-known/jwks.json`.
   - Trusted internal services can retrieve active/retiring secrets via `GET /admin/hs-secret` (authenticated via `x-admin-secret`) or validate tokens via `POST /verify`.
3. **Key Rotation Lifecycle:**
   - Calling `POST /admin/rotate` marks current active keys as `retiring` (with a 24h + 1m grace buffer) and generates fresh `active` keys.
   - New tokens are signed with the new `kid`, while tokens signed with retiring keys continue to pass verification until expiration.

---

## API Documentation

For full request/response schemas, status codes, rate limits, and cURL examples, see **[ENDPOINTS.md](./ENDPOINTS.md)**.
