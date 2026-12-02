package io.authfi.dpop;

import com.google.gson.Gson;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jwt.SignedJWT;
import io.authfi.AuthFIException;
import org.junit.jupiter.api.Test;

import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class DPoPTest {

    @SuppressWarnings("unchecked")
    private static Map<String, Object> claimsOf(String proof) {
        String payload = proof.split("\\.")[1];
        return new Gson().fromJson(new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8), Map.class);
    }

    private static boolean verifies(DPoPKey key, String proof) throws Exception {
        SignedJWT jwt = SignedJWT.parse(proof);
        JWK jwk = JWK.parse(new Gson().toJson(jwt.getHeader().getJWK().toJSONObject()));
        return key.alg().equals("EdDSA")
            ? jwt.verify(new Ed25519Verifier((OctetKeyPair) jwk))
            : jwt.verify(new ECDSAVerifier((ECKey) jwk));
    }

    private static String sha256(String s) throws Exception {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void anEd25519ProofIsSignedTypedAndBoundToTheRequest() throws Exception {
        DPoPKey key = new DPoPKey("EdDSA");
        String proof = key.proof("get", "https://api.authfi.io/v1/x?a=1#frag", 1_700_000_000L, "tok.en.sig", "n-1");
        SignedJWT jwt = SignedJWT.parse(proof);
        assertEquals("dpop+jwt", jwt.getHeader().getType().getType());
        assertEquals("EdDSA", jwt.getHeader().getAlgorithm().getName());
        assertTrue(verifies(key, proof), "the signature verifies under the key in the header");
        Map<String, Object> c = claimsOf(proof);
        assertEquals("GET", c.get("htm"));
        assertEquals("https://api.authfi.io/v1/x", c.get("htu"));
        assertEquals(1_700_000_000.0, ((Number) c.get("iat")).doubleValue());
        assertEquals(sha256("tok.en.sig"), c.get("ath"));
        assertEquals("n-1", c.get("nonce"));
        assertNotNull(c.get("jti"));
    }

    @Test
    void aProofAtTheTokenEndpointCarriesNoAthAndNoNonceUnlessGiven() {
        DPoPKey key = new DPoPKey("EdDSA");
        Map<String, Object> c = claimsOf(key.proof("POST", "https://x.example/oauth/token", 1L, null, null));
        assertFalse(c.containsKey("ath"));
        assertFalse(c.containsKey("nonce"));
    }

    @Test
    void everyAttemptHasItsOwnJti() {
        DPoPKey key = new DPoPKey("EdDSA");
        String a = (String) claimsOf(key.proof("GET", "https://x.example/", 1L, null, null)).get("jti");
        String b = (String) claimsOf(key.proof("GET", "https://x.example/", 1L, null, null)).get("jti");
        assertNotEquals(a, b);
    }

    @Test
    void aP256ProofVerifiesToo() throws Exception {
        DPoPKey key = new DPoPKey("ES256");
        String proof = key.proof("POST", "https://x.example/t", 5L, null, null);
        assertEquals("ES256", SignedJWT.parse(proof).getHeader().getAlgorithm().getName());
        assertTrue(verifies(key, proof));
    }

    @Test
    void theThumbprintIsTheRfc7638OneOfThePublicKey() throws Exception {
        for (String alg : List.of("EdDSA", "ES256")) {
            DPoPKey key = new DPoPKey(alg);
            JWK jwk = JWK.parse(new Gson().toJson(key.publicJwk()));
            assertEquals(jwk.computeThumbprint().toString(), key.thumbprint(), alg);
        }
    }

    @Test
    void aKeyIsEdDsaOrEs256Only() {
        assertThrows(IllegalArgumentException.class, () -> new DPoPKey("RS256"));
        assertThrows(IllegalArgumentException.class, () -> new DPoPKey("none"));
        assertThrows(IllegalArgumentException.class, () -> new DPoPKey(null));
    }

    @Test
    void thePrivateHalfIsNeitherSerializableNorPrinted() {
        assertFalse(Serializable.class.isAssignableFrom(DPoPKey.class));
        DPoPKey key = new DPoPKey("EdDSA");
        assertFalse(key.publicJwk().containsKey("d"));
        assertTrue(key.toString().contains(key.thumbprint()));
        assertFalse(key.toString().contains("PRIVATE"));
    }

    @Test
    void theRunKeyIsOnePerAlgorithmAndFollowsWhatTheProjectAccepts() {
        assertSame(DPoP.runKey("EdDSA"), DPoP.keyFor(List.of()));
        assertSame(DPoP.runKey("EdDSA"), DPoP.keyFor(List.of("ES256", "EdDSA")));
        assertSame(DPoP.runKey("ES256"), DPoP.keyFor(List.of("ES256")));
        assertNull(DPoP.keyFor(List.of("RS256", "PS256")), "no algorithm in common: the token stays Bearer");
    }

    @Test
    void htuDropsQueryAndFragment() {
        assertEquals("https://a.example/p", DPoP.htu("https://a.example/p?x=1"));
        assertEquals("https://a.example/p", DPoP.htu("https://a.example/p#f"));
        assertEquals("https://a.example/p", DPoP.htu("https://a.example/p#f?x"));
        assertEquals("https://a.example/p", DPoP.htu("https://a.example/p"));
    }

    private static String boundToken(String jkt) {
        String payload = jkt == null ? "{\"sub\":\"agt_1\"}" : "{\"sub\":\"agt_1\",\"cnf\":{\"jkt\":\"" + jkt + "\"}}";
        return "e30." + Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".s";
    }

    @Test
    void aBoundTokenNamesTheKeyWeHold() {
        DPoPKey key = new DPoPKey("EdDSA");
        assertSame(key, DPoP.boundKey("DPoP", boundToken(key.thumbprint()), key));
        assertSame(key, DPoP.boundKey("dpop", boundToken(key.thumbprint()), key));
    }

    @Test
    void aBearerTokenStaysBearer() {
        assertNull(DPoP.boundKey("Bearer", boundToken(null), new DPoPKey("EdDSA")));
        assertNull(DPoP.boundKey(null, "opaque", null));
    }

    @Test
    void aTokenBoundToAnotherKeyIsRefused() {
        DPoPKey key = new DPoPKey("EdDSA");
        AuthFIException other = assertThrows(AuthFIException.class,
            () -> DPoP.boundKey("DPoP", boundToken(new DPoPKey("EdDSA").thumbprint()), key));
        assertEquals("dpop_binding_mismatch", other.getCode());
        assertThrows(AuthFIException.class, () -> DPoP.boundKey("DPoP", boundToken(null), key));
        assertThrows(AuthFIException.class, () -> DPoP.boundKey("DPoP", "not-a-jwt", key));
        assertThrows(AuthFIException.class, () -> DPoP.boundKey("DPoP", boundToken(key.thumbprint()), null));
    }

    @Test
    void aNonceChallengeIsA400Or401WithANonceAndTheUseNonceError() {
        assertTrue(DPoP.isNonceChallenge(401, "n", "DPoP error=\"use_dpop_nonce\"", ""));
        assertTrue(DPoP.isNonceChallenge(400, "n", null, "{\"error\":\"use_dpop_nonce\"}"));
        assertFalse(DPoP.isNonceChallenge(401, null, "DPoP error=\"use_dpop_nonce\"", ""), "no nonce sent");
        assertFalse(DPoP.isNonceChallenge(401, " ", "DPoP error=\"use_dpop_nonce\"", ""), "a blank nonce");
        assertFalse(DPoP.isNonceChallenge(401, "n", "DPoP error=\"invalid_token\"", "{\"error\":\"invalid_token\"}"));
        assertFalse(DPoP.isNonceChallenge(403, "n", "DPoP error=\"use_dpop_nonce\"", "{\"error\":\"use_dpop_nonce\"}"));
        assertFalse(DPoP.isNonceChallenge(200, "n", null, "{}"));
        assertFalse(DPoP.isNonceChallenge(400, "n", null, "not json"));
    }

    @Test
    void headersAreDpopWithAProofWhenBoundAndBearerWhenNot() throws Exception {
        DPoPKey key = new DPoPKey("EdDSA");
        Map<String, String> bound = DPoP.authorizationHeaders("tok", key, "GET", "https://a.example/p?q=1", 9L, "nn");
        assertEquals("DPoP tok", bound.get("Authorization"));
        Map<String, Object> c = claimsOf(bound.get("DPoP"));
        assertEquals(sha256("tok"), c.get("ath"));
        assertEquals("nn", c.get("nonce"));
        Map<String, String> bearer = DPoP.authorizationHeaders("tok", null, "GET", "https://a.example/p", 9L, "nn");
        assertEquals("Bearer tok", bearer.get("Authorization"));
        assertFalse(bearer.containsKey("DPoP"));
    }

    @Test
    void aNonceIsKeptPerOrigin() {
        NonceCache cache = new NonceCache();
        cache.remember("https://a.example/oauth/token", "n1");
        assertEquals("n1", cache.get("https://A.example/other/path"));
        assertNull(cache.get("https://b.example/oauth/token"));
        assertNull(cache.get("https://a.example:8443/oauth/token"));
        cache.remember("https://a.example/x", " ");
        cache.remember("https://a.example/x", null);
        assertEquals("n1", cache.get("https://a.example/"), "a blank nonce does not replace the held one");
    }
}
