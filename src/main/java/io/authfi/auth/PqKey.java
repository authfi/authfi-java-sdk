package io.authfi.auth;

/**
 * A post-quantum verification key from the issuer's PQ JWKS.
 *
 * @param kid the key id the token header names
 * @param alg {@code ML-DSA-44}, {@code ML-DSA-44-Ed25519} or {@code ML-DSA-87}; a token must carry the same value
 * @param pub the raw public key: 1312 bytes, or 1312 plus the 32-byte Ed25519 key for the composite, 2592 for ML-DSA-87
 */
record PqKey(String kid, String alg, byte[] pub) {
}
