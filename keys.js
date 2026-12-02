import fs from 'node:fs/promises';
import * as jose from 'jose';

const KEY_FILE = process.env.KEY_FILE || './keys.json';
const MAX_TOKEN_LIFETIME_MS = 24 * 60 * 60 * 1000; // 24 hours max

// Holds active and recently retired keys in memory
let keyStore = [];

// Remove retired keys whose tokens have all expired
export async function cleanupExpiredKeys() {
	const now = Date.now();
	const validKeys = keyStore.filter((k) => k.status === 'active' || k.expiresAt > now);

	if (validKeys.length !== keyStore.length) {
		keyStore = validKeys;
		await fs.writeFile(KEY_FILE, JSON.stringify(keyStore, null, 2));
	}
}

// Create a new key for a specific algorithm
async function createKey(alg) {
	if (alg === 'HS256') {
		const secret = await jose.generateSecret('HS256', { extractable: true });
		const privateJwk = await jose.exportJWK(secret);
		const kid = await jose.calculateJwkThumbprint(privateJwk);

		return { kid, alg, status: 'active', privateJwk };
	}

	// Asymmetric keys (ES256 & RS256)
	const { publicKey, privateKey } = await jose.generateKeyPair(alg, { extractable: true });
	const publicJwk = await jose.exportJWK(publicKey);
	const privateJwk = await jose.exportJWK(privateKey);
	const kid = await jose.calculateJwkThumbprint(publicJwk);

	publicJwk.kid = kid;
	publicJwk.alg = alg;
	publicJwk.use = 'sig';

	return { kid, alg, status: 'active', privateJwk, publicJwk };
}

// Rotate keys safely without breaking active tokens
export async function rotateKeys() {
	const retireTime = Date.now() + MAX_TOKEN_LIFETIME_MS + 60_000; // 24h + 1m buffer

	// 1. Mark current active keys as 'retiring'
	for (const key of keyStore) {
		if (key.status === 'active') {
			key.status = 'retiring';
			key.expiresAt = retireTime;
		}
	}

	// 2. Generate brand new active keys
	for (const alg of ['ES256', 'RS256', 'HS256']) {
		keyStore.push(await createKey(alg));
	}

	await cleanupExpiredKeys();
	await fs.writeFile(KEY_FILE, JSON.stringify(keyStore, null, 2));
}

// Load keys from disk, or generate fresh ones on first run
export async function initKeys() {
	try {
		const fileData = await fs.readFile(KEY_FILE, 'utf-8');
		keyStore = JSON.parse(fileData);
		await cleanupExpiredKeys();
	} catch {
		await rotateKeys(); // First run: create initial keys
	}
}

// Get the current active signing key
export async function getSigningKey(alg) {
	const record = keyStore.find((k) => k.alg === alg && k.status === 'active');
	if (!record) throw new Error(`No active key for ${alg}`);

	const cryptoKey = await jose.importJWK(record.privateJwk, alg);
	return { kid: record.kid, cryptoKey };
}

// Get any valid key (active or retiring) by its ID for verification
export async function getVerificationKey(kid) {
	const record = keyStore.find((k) => k.kid === kid);
	if (!record) return null;

	// Use publicJwk for ES256/RS256, privateJwk (the shared secret) for HS256
	const jwkToImport = record.publicJwk || record.privateJwk;
	const cryptoKey = await jose.importJWK(jwkToImport, record.alg);
	return { alg: record.alg, cryptoKey };
}

// Return ONLY public keys (ES256 & RS256) for /.well-known/jwks.json
export function getPublicJwks() {
	return {
		keys: keyStore.filter((k) => k.publicJwk).map((k) => k.publicJwk)
	};
}

// Return active and retiring HS256 secrets (for internal admin/trusted services only)
export function getHsSecrets() {
  return {
    keys: keyStore
      .filter((k) => k.alg === 'HS256')
      .map((k) => ({
        kid: k.kid,
        alg: k.alg,
        status: k.status,
        expiresAt: k.expiresAt || null,
        secret: k.privateJwk.k, // Base64url-encoded symmetric secret
        jwk: k.privateJwk,
      })),
  };
}
