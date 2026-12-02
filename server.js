import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import * as jose from 'jose';
import { initKeys, rotateKeys, cleanupExpiredKeys, getSigningKey, getVerificationKey, getPublicJwks, getHsSecrets } from './keys.js';
import rateLimit from 'express-rate-limit';

const app = express();

const { PORT = 3000, ISSUER, ADMIN_SECRET } = process.env;
const ALLOWED_ALGS = ['ES256', 'RS256', 'HS256'];
const RESERVED_CLAIMS = ['iss', 'aud', 'exp', 'iat', 'nbf', 'sub', 'jti'];
const MAX_EXPIRES_MINS = 24 * 60; // 1440 minutes (24 hours) max

// Security & JSON middleware
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '10kb' }));

// Trust reverse proxy (Nginx, Cloudflare, AWS ALB) for accurate client IPs
app.set('trust proxy', 1);

// 1. General limiter for all routes (100 requests per 15 mins)
const generalLimiter = rateLimit({
	windowMs: 15 * 60 * 1000,
	max: 100,
	standardHeaders: true,
	legacyHeaders: false,
	message: { error: 'Too many requests, please try again later.' }
});

// 2. Stricter limiter for /token and /verify (30 requests per minute)
const authLimiter = rateLimit({
	windowMs: 60 * 1000,
	max: 30,
	standardHeaders: true,
	legacyHeaders: false,
	message: { error: 'Rate limit exceeded for token operations.' }
});

// 3. Strict limiter for /admin/rotate (5 requests per hour)
const adminLimiter = rateLimit({
	windowMs: 60 * 60 * 1000,
	max: 5,
	standardHeaders: true,
	legacyHeaders: false,
	message: { error: 'Too many rotation attempts.' }
});

app.use(generalLimiter);

// 4. Health Check (for Docker / Load Balancers)
app.get('/health', (req, res) => {
	res.json({ status: 'ok' });
});

// 5. Public JWKS Endpoint
app.get('/.well-known/jwks.json', (req, res) => {
	res.set('Cache-Control', 'public, max-age=300'); // Cache for 5 mins
	res.json(getPublicJwks());
});

// 6. Protected Admin Endpoint to Retrieve HS256 Secret(s)
app.get('/admin/hs-secret', adminLimiter, (req, res) => {
  if (req.headers['x-admin-secret'] !== ADMIN_SECRET) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  res.set('Cache-Control', 'no-store'); // Never cache secrets in proxies/browsers
  res.json(getHsSecrets());
});

// 7. Issue a Signed Token
app.post('/token', authLimiter, async (req, res, next) => {
	try {
		const { alg, sub, aud, claims = {}, expiresIn = 15, notBeforeIn = 0 } = req.body;

		if (!sub) return res.status(400).json({ error: 'sub (user ID) is required' });
		if (!aud || (typeof aud !== 'string' && !Array.isArray(aud))) {
      return res.status(400).json({ error: 'aud must be a non-empty string or array of strings' });
    }
        if (!alg) {
			return res.status(400).json({ error: 'alg is required' });
		}
		if (!ALLOWED_ALGS.includes(alg)) {
			return res.status(400).json({ error: 'alg must be ES256, RS256, or HS256' });
		}
		if (claims && (typeof claims !== 'object' || Array.isArray(claims))) {
			return res.status(400).json({ error: 'claims must be a plain JSON object' });
		}
		if (!Number.isInteger(expiresIn) || expiresIn < 1 || expiresIn > MAX_EXPIRES_MINS) {
			return res.status(400).json({
				error: `expiresIn must be an integer between 1 and ${MAX_EXPIRES_MINS} minutes`
			});
		}
		if (!Number.isInteger(notBeforeIn) || notBeforeIn < 0 || notBeforeIn > MAX_EXPIRES_MINS) {
			return res.status(400).json({
				error: `notBeforeIn must be an integer between 0 and ${MAX_EXPIRES_MINS} minutes`
			});
		}

		// Filter out reserved JWT claims so users cannot override them
		const safeClaims = Object.fromEntries(Object.entries(claims).filter(([key]) => !RESERVED_CLAIMS.includes(key)));
		const { kid, cryptoKey } = await getSigningKey(alg);

		// Calculate nbf timestamp in seconds (now + notBeforeIn minutes)
		const nowSeconds = Math.floor(Date.now() / 1000);
		const nbfSeconds = nowSeconds + notBeforeIn * 60;

        const token = await new jose.SignJWT(safeClaims)
			.setProtectedHeader({ alg, kid })
			.setSubject(sub)
			.setIssuer(ISSUER)
			.setAudience(aud)
			.setIssuedAt(nowSeconds)
			.setNotBefore(nbfSeconds)
			.setExpirationTime(nowSeconds + expiresIn * 60)
			.sign(cryptoKey);

		res.json({ alg, kid, token, notBeforeInMins: notBeforeIn, expiresInMins: expiresIn });
	} catch (err) {
		next(err);
	}
});

// 8. Verify a Token
app.post('/verify', authLimiter, async (req, res) => {
	const { token, aud } = req.body;
	if (!token) return res.status(400).json({ error: 'token is required' });

	try {
		const { kid, alg } = jose.decodeProtectedHeader(token);
		if (!kid || !ALLOWED_ALGS.includes(alg)) {
			return res.status(401).json({ valid: false, error: 'Invalid token header' });
		}

		const keyRecord = await getVerificationKey(kid);
		if (!keyRecord || keyRecord.alg !== alg) {
			return res.status(401).json({ valid: false, error: 'Unknown or expired key' });
		}

		const { payload } = await jose.jwtVerify(token, keyRecord.cryptoKey, {
			algorithms: [alg],
			issuer: ISSUER,
			audience: aud,
            clockTolerance: 5
		});

		res.json({ valid: true, payload });
	} catch (err) {
		res.status(401).json({ valid: false, error: err.message });
	}
});

// 8. Protected Key Rotation Endpoint
app.post('/admin/rotate', adminLimiter, async (req, res, next) => {
	try {
		if (req.headers['x-admin-secret'] !== ADMIN_SECRET) {
			return res.status(403).json({ error: 'Forbidden' });
		}

		await rotateKeys();
		res.json({ message: 'Keys rotated successfully' });
	} catch (err) {
		next(err);
	}
});

// 9. Global Error Handler (prevents leaking stack traces)
app.use((err, req, res, _next) => {
	console.error(err);
	res.status(500).json({ error: 'Internal server error' });
});

// Start Server
await initKeys();

// Clean up expired retired keys every minute
const cleanupTimer = setInterval(() => cleanupExpiredKeys().catch(console.error), 60_000);

const server = app.listen(PORT, () => {
	console.log(`Production JWKS server running on port ${PORT}`);
});

// Graceful Shutdown
process.on('SIGTERM', () => {
	clearInterval(cleanupTimer);
	server.close(() => process.exit(0));
});
