// Ed25519 JWT signing for agent tokens

import { calculateThumbprint } from '@hellocoop/httpsig'

const textEncoder = new TextEncoder()

function base64urlEncode(data: Uint8Array): string {
  let binary = ''
  for (const byte of data) {
    binary += String.fromCharCode(byte)
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function base64urlDecode(str: string): Uint8Array {
  const padded = str + '='.repeat((4 - (str.length % 4)) % 4)
  const binary = atob(padded.replace(/-/g, '+').replace(/_/g, '/'))
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

export async function importSigningKey(jwkJson: string): Promise<CryptoKey> {
  const jwk = JSON.parse(jwkJson)
  return crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'Ed25519' },
    false,
    ['sign']
  )
}

export async function getPublicJWK(jwkJson: string): Promise<JsonWebKey & { kid: string }> {
  const jwk = JSON.parse(jwkJson)
  // Strip private key material AND any private-half operational hints
  // (key_ops: ["sign"], ext) that WebCrypto carries over when exporting
  // the private JWK. Published JWKS keys are for verification only.
  // Per draft-hardt-httpbis-signature-key-08 (RFC 9864) every published
  // JWK must carry a fully-specified alg; the SIGNING_KEY secret is a
  // WebCrypto-exported Ed25519 JWK without one, so stamp it here.
  const { d: _d, key_ops: _ops, ext: _ext, ...rest } = jwk
  const publicJwk = { ...rest, key_ops: ['verify'], alg: 'Ed25519' }
  // Compute kid as thumbprint of the required public members only
  const kid = await computeJwkThumbprint(publicJwk)
  return { ...publicJwk, kid }
}

// Keep only the RFC 7638 required public-key members plus `alg`. Drops d
// (private), key_ops, ext, and any other WebCrypto-inserted hints. Use for
// cnf.jwk in agent_token / resource_token so the confirmation key is in the
// canonical form verifiers can directly thumbprint. `alg` is preserved:
// httpsig 2.0 (signature-key -08) takes the algorithm from the JWK's alg
// member and rejects a key without one, and RFC 7638 thumbprints ignore it.
export function sanitizeCnfJwk(jwk: JsonWebKey): JsonWebKey {
  const alg = jwk.alg ? { alg: jwk.alg } : {}
  if (jwk.kty === 'OKP') return { kty: 'OKP', crv: jwk.crv, x: jwk.x, ...alg }
  if (jwk.kty === 'EC') return { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y, ...alg }
  if (jwk.kty === 'RSA') return { kty: 'RSA', n: jwk.n, e: jwk.e, ...alg }
  // RFC 9964 (ML-DSA): pub is the public key, priv the private seed.
  if (jwk.kty === 'AKP') {
    const { pub } = jwk as JsonWebKey & { pub?: string }
    return { kty: 'AKP', pub, ...alg } as JsonWebKey
  }
  const { d: _d, key_ops: _ops, ext: _ext, ...rest } = jwk as unknown as Record<string, unknown>
  return rest as unknown as JsonWebKey
}

// JWK thumbprint (RFC 7638; RFC 9964 for AKP). The members depend on kty:
// crv, kty, x for OKP; e, kty, n for RSA; crv, kty, x, y for EC; alg, kty,
// pub for AKP. The browser agent's cnf key is RS256, so an OKP-only
// thumbprint would give every RSA key the same value.
export async function computeJwkThumbprint(jwk: JsonWebKey): Promise<string> {
  return calculateThumbprint(jwk)
}

export async function signJWT(
  header: Record<string, string>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey
): Promise<string> {
  const headerB64 = base64urlEncode(textEncoder.encode(JSON.stringify(header)))
  const payloadB64 = base64urlEncode(textEncoder.encode(JSON.stringify(payload)))
  const signingInput = `${headerB64}.${payloadB64}`
  const signature = await crypto.subtle.sign(
    'Ed25519',
    privateKey,
    textEncoder.encode(signingInput)
  )
  const signatureB64 = base64urlEncode(new Uint8Array(signature))
  return `${signingInput}.${signatureB64}`
}

export function generateJTI(): string {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return base64urlEncode(bytes)
}

export function decodeJWTPayload(jwt: string): Record<string, unknown> {
  const parts = jwt.split('.')
  const json = new TextDecoder().decode(base64urlDecode(parts[1]))
  return JSON.parse(json)
}

export function decodeJWTHeader(jwt: string): Record<string, unknown> {
  const parts = jwt.split('.')
  const json = new TextDecoder().decode(base64urlDecode(parts[0]))
  return JSON.parse(json)
}

// Verify a signed JWT against a JWKS. Finds the verification key by `kid`
// (falling back to first key if no kid), rejects unsupported algs, and
// checks the signature. Callers are responsible for payload claim checks
// (iss/aud/exp/nbf/jti).
// Maps JWT alg → WebCrypto import/verify parameters. Extend here for new
// algorithms. Hellō's issuer JWKS uses RS256; our own JWKS uses Ed25519.
// AAuth requires every party to verify RS256 and ML-DSA-65.
//
// `EdDSA` is deliberately absent, on both sides. We emit the
// fully-specified `Ed25519`, and we refuse the polymorphic identifier on
// input: "Implementations MUST NOT accept none, the polymorphic EdDSA
// identifier, or any symmetric algorithm"
// (draft-hardt-oauth-aauth-protocol §Signature Algorithms). There is no
// transition allowance in the spec, so there is none here.
//
// Flag day: Wallet's svr/issuer/sign.js:32 still heads every aa-auth+jwt
// and aa-person+jwt with `EdDSA`, so /api/demo rejects live PS auth tokens
// until that ships `Ed25519` for AAuth token types.
const JWT_ALG_PARAMS: Record<string, { importAlgo: any; verifyAlgo: any }> = {
  Ed25519: { importAlgo: { name: 'Ed25519' }, verifyAlgo: 'Ed25519' },
  RS256: {
    importAlgo: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    verifyAlgo: 'RSASSA-PKCS1-v1_5',
  },
  ES256: {
    importAlgo: { name: 'ECDSA', namedCurve: 'P-256' },
    verifyAlgo: { name: 'ECDSA', hash: 'SHA-256' },
  },
  // RFC 9964. AKP JWK. Needs the webcrypto_modern_algorithms compatibility flag.
  'ML-DSA-65': { importAlgo: { name: 'ML-DSA-65' }, verifyAlgo: { name: 'ML-DSA-65' } },
}

export async function verifyJWT(
  jwt: string,
  jwks: { keys: JsonWebKey[] }
): Promise<{ header: Record<string, unknown>; payload: Record<string, unknown> }> {
  const parts = jwt.split('.')
  if (parts.length !== 3) throw new Error('invalid JWT format')
  const [headerB64, payloadB64, signatureB64] = parts

  const header = JSON.parse(new TextDecoder().decode(base64urlDecode(headerB64)))
  const algParams = JWT_ALG_PARAMS[header.alg]
  if (!algParams) {
    throw new Error(`unsupported alg: ${header.alg}`)
  }

  // Match by kid when present; otherwise accept a single-key JWKS.
  const candidates = jwks.keys.filter((k) =>
    header.kid ? (k as { kid?: string }).kid === header.kid : true
  )
  if (candidates.length === 0) throw new Error('no matching key in JWKS')

  const signingInput = textEncoder.encode(`${headerB64}.${payloadB64}`)
  const signature = base64urlDecode(signatureB64)

  for (const jwk of candidates) {
    try {
      // Strip alg from OKP keys only: signature-key -08 JWKS keys carry the
      // fully-specified alg "Ed25519" (RFC 9864), which workerd's importKey
      // rejects for OKP keys (it only accepts "EdDSA" or no alg). The
      // algorithm is passed explicitly via importAlgo, so alg is redundant
      // there. An AKP (ML-DSA) key must keep alg: workerd requires it on
      // import.
      //
      // DO NOT REMOVE while fixing an emit-side alg. Emitting "Ed25519"
      // (headers, JWKS, cnf.jwk) and stripping it before importKey are
      // opposite ends of the same pipe. Tests run under environment:
      // 'node', where this import succeeds either way — breaking it passes
      // CI and fails on deploy to workerd.
      const { alg: _alg, ...stripped } = jwk as JsonWebKey & { alg?: string }
      const importJwk = jwk.kty === 'OKP' ? stripped : jwk
      const key = await crypto.subtle.importKey(
        'jwk',
        { ...importJwk, key_ops: ['verify'] },
        algParams.importAlgo,
        false,
        ['verify']
      )
      // RFC 7518 §3.3: an RSA key MUST be at least 2048 bits.
      const bits = (key.algorithm as { modulusLength?: number }).modulusLength ?? 0
      if (jwk.kty === 'RSA' && bits < 2048) continue
      const ok = await crypto.subtle.verify(
        algParams.verifyAlgo,
        key,
        signature as unknown as ArrayBuffer,
        signingInput as unknown as ArrayBuffer
      )
      if (ok) {
        const payload = JSON.parse(new TextDecoder().decode(base64urlDecode(payloadB64)))
        return { header, payload }
      }
    } catch {
      // try next key
    }
  }
  throw new Error('signature verification failed')
}

export { base64urlEncode, base64urlDecode }
