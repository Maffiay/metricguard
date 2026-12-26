import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Offline ES256 (ECDSA P-256 / SHA-256) public verification key ONLY.
 * No private keys, no network calls, no telemetry.
 */
export const OFFICIAL_PUBLIC_KEY_PEM = [
  '-----BEGIN PUBLIC KEY-----',
  'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEBBxgP2ZpRpnTX29SpyfgUb8Ad87g',
  'rQDsCHMBR5/nVWAvw53mzLswLSk8FPpAg8x5tfelhjqszlaW9ShM6hofGQ==',
  '-----END PUBLIC KEY-----',
].join('\n');

export const PRO_FEATURES = Object.freeze({
  team: ['sarif', 'html', 'policy', 'baseline', 'budget'],
  org: ['sarif', 'html', 'policy', 'baseline', 'budget', 'org_multi_repo'],
});

export function base64UrlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error('Invalid base64url characters');
  }
  const padLen = (4 - (str.length % 4)) % 4;
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  return Buffer.from(b64, 'base64');
}

/**
 * Verifies an offline MG1.<payload_b64url>.<sig_b64url> ES256 Pro license token.
 */
export function verifyLicense(token, options = {}) {
  const publicKeyPem = options.publicKeyPem || OFFICIAL_PUBLIC_KEY_PEM;
  const nowSec = typeof options.nowSec === 'number' ? options.nowSec : Math.floor(Date.now() / 1000);

  if (!token || typeof token !== 'string') {
    return { valid: false, tier: 'free', reason: 'No license key provided', features: [] };
  }

  const trimmed = token.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3 || parts[0] !== 'MG1') {
    return { valid: false, tier: 'free', reason: 'Malformed license format (expected MG1.<payload>.<signature>)', features: [] };
  }

  const [prefix, payloadB64, sigB64] = parts;
  let payloadBuf;
  let sigBuf;
  try {
    payloadBuf = base64UrlDecode(payloadB64);
    sigBuf = base64UrlDecode(sigB64);
  } catch {
    return { valid: false, tier: 'free', reason: 'Invalid base64url encoding in license token', features: [] };
  }

  if (sigBuf.length !== 64) {
    return { valid: false, tier: 'free', reason: 'Invalid ES256 signature length', features: [] };
  }

  const signingInput = Buffer.from(`${prefix}.${payloadB64}`, 'utf8');
  let verified = false;
  try {
    verified = crypto.verify(
      'sha256',
      signingInput,
      { key: publicKeyPem, dsaEncoding: 'ieee-p1363' },
      sigBuf,
    );
  } catch {
    return { valid: false, tier: 'free', reason: 'Cryptographic signature verification failed', features: [] };
  }

  if (!verified) {
    return { valid: false, tier: 'free', reason: 'Signature mismatch — license token is invalid or tampered', features: [] };
  }

  let claims;
  try {
    claims = JSON.parse(payloadBuf.toString('utf8'));
  } catch {
    return { valid: false, tier: 'free', reason: 'Corrupt JSON payload inside license token', features: [] };
  }

  if (!claims || claims.v !== 1 || !['team', 'org'].includes(claims.tier) || typeof claims.id !== 'string' || !claims.id) {
    return { valid: false, tier: 'free', reason: 'Invalid license claims structure', features: [] };
  }

  if (claims.exp !== null && claims.exp !== undefined) {
    if (typeof claims.exp !== 'number' || claims.exp < nowSec) {
      return { valid: false, tier: 'free', reason: 'License key has expired', features: [], id: claims.id };
    }
  }

  return {
    valid: true,
    tier: claims.tier,
    id: claims.id,
    org: claims.org || 'Licensed Workspace',
    seats: claims.seats || (claims.tier === 'org' ? 999 : 10),
    iat: claims.iat || null,
    exp: claims.exp ?? null,
    features: PRO_FEATURES[claims.tier] || [],
    reason: 'OK',
  };
}

/**
 * Resolves a license token from CLI flag -> METRICGUARD_LICENSE env -> .metricguard.license file.
 */
export function resolveLicenseToken(cliFlagValue, cwd = process.cwd()) {
  if (cliFlagValue && typeof cliFlagValue === 'string' && cliFlagValue.trim()) {
    const val = cliFlagValue.trim();
    if (!val.startsWith('MG1.') && fs.existsSync(val) && fs.statSync(val).isFile()) {
      return fs.readFileSync(val, 'utf8').trim();
    }
    return val;
  }
  if (process.env.METRICGUARD_LICENSE && process.env.METRICGUARD_LICENSE.trim()) {
    return process.env.METRICGUARD_LICENSE.trim();
  }
  const dotFile = path.join(cwd, '.metricguard.license');
  if (fs.existsSync(dotFile) && fs.statSync(dotFile).isFile()) {
    return fs.readFileSync(dotFile, 'utf8').trim();
  }
  return '';
}

export function hasProFeature(licenseResult, featureName) {
  return Boolean(licenseResult && licenseResult.valid && Array.isArray(licenseResult.features) && licenseResult.features.includes(featureName));
}
