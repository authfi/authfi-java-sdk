package io.authfi.auth;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import io.authfi.AuthFIException;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Runs the shared composite-token vectors (the same files kernel pqsig and every SDK use). */
class PqVectorsTest {

    private static final HexFormat HEX = HexFormat.of();

    static JsonObject load(String name) throws IOException {
        try (InputStream in = PqVectorsTest.class.getResourceAsStream("/vectors/" + name)) {
            assertNotNull(in, name);
            return JsonParser.parseReader(new InputStreamReader(in, StandardCharsets.UTF_8)).getAsJsonObject();
        }
    }

    static String text(String name) throws IOException {
        try (InputStream in = PqVectorsTest.class.getResourceAsStream("/vectors/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    static TokenVerifier verifier(boolean pqAvailable, String... algorithms) throws Exception {
        PqKeySource pq = pqAvailable
            ? kid -> RemotePqKeySource.parse(text("jwks-pq.json")).stream().filter(k -> k.kid().equals(kid)).toList()
            : kid -> {
                throw new IOException("the PQ JWKS is unavailable");
            };
        TokenVerifier.Builder b = TokenVerifier.builder(TokenVerifierTest.testConfig())
            .audience("vectors-api")
            .issuer("https://vectors.authfi.test")
            .keys(new ImmutableJWKSet<>(JWKSet.parse(text("jwks-classical.json"))))
            .pqKeys(pq);
        if (algorithms.length > 0) b.algorithms(algorithms);
        return b.build();
    }

    @Test
    void everyVectorTokenIsAcceptedOrRefusedAsRecorded() throws Exception {
        JsonObject doc = load("tokens.json");
        JsonArray tokens = doc.getAsJsonArray("tokens");
        assertEquals(30, tokens.size());
        List<String> allow = doc.getAsJsonArray("allowed_algs").asList().stream().map(JsonElement::getAsString).toList();
        TokenVerifier both = verifier(true, allow.toArray(String[]::new));
        TokenVerifier classicalOnly = verifier(false, allow.toArray(String[]::new));
        for (JsonElement el : tokens) {
            JsonObject t = el.getAsJsonObject();
            String name = t.get("name").getAsString();
            TokenVerifier v = t.get("jwks").getAsString().equals("classical") ? classicalOnly : both;
            String token = t.get("token").getAsString();
            if (t.get("valid").getAsBoolean()) {
                assertEquals("user-1", v.verify(token).sub(), name);
            } else {
                AuthFIException e = assertThrows(AuthFIException.class, () -> v.verify(token), name);
                assertTrue(e.getStatus() == 401 || e.getStatus() == 503, name);
            }
        }
    }

    private static String token(String name) throws IOException {
        for (JsonElement el : load("tokens.json").getAsJsonArray("tokens")) {
            if (el.getAsJsonObject().get("name").getAsString().equals(name)) {
                return el.getAsJsonObject().get("token").getAsString();
            }
        }
        throw new AssertionError(name);
    }

    private static void refused(String name, boolean pq, String code, int status) throws Exception {
        AuthFIException e = assertThrows(AuthFIException.class, () -> verifier(pq, "ES256", "ML-DSA-44", "ML-DSA-44-Ed25519").verify(token(name)), name);
        assertEquals(code, e.getCode(), name);
        assertEquals(status, e.getStatus(), name);
    }

    @Test
    void refusalsCarryTheStableCodes() throws Exception {
        refused("composite_against_classical_only_key", true, "token_key_unknown", 401);
        refused("composite_unknown_kid", true, "token_key_unknown", 401);
        refused("composite_alg_names_mldsa_key", true, "token_key_unknown", 401);
        refused("mldsa44_alg_names_composite_key", true, "token_key_unknown", 401);
        refused("composite_bad_mldsa_half", true, "token_signature_invalid", 401);
        refused("composite_bad_ed25519_half", true, "token_signature_invalid", 401);
        refused("composite_halves_swapped", true, "token_signature_invalid", 401);
        refused("composite_mldsa_half_only", true, "token_signature_invalid", 401);
        refused("composite_ed25519_half_only", true, "token_signature_invalid", 401);
        refused("composite_pq_jwks_unavailable", false, "token_key_unknown", 503);
        refused("mldsa44_only_in_classical_jwks", false, "token_key_unknown", 503);
        refused("composite_unknown_crit", true, "token_claims_invalid", 401);
        refused("composite_expired", true, "token_expired", 401);
        refused("alg_none", true, "token_malformed", 401);
        refused("alg_mldsa65_not_allowed", true, "token_signature_invalid", 401);
        refused("alg_lowercase", true, "token_signature_invalid", 401);
    }

    @Test
    void theAppPinsTheAlgorithmAndTheTokenNeverChoosesIt() throws Exception {
        JsonObject doc = load("pinning.json");
        JWKSet classical = JWKSet.parse(text("jwks-classical.json"));
        List<com.nimbusds.jose.jwk.JWK> keys = new java.util.ArrayList<>(classical.getKeys());
        for (JsonElement k : doc.getAsJsonArray("extra_classical_keys")) {
            keys.add(com.nimbusds.jose.jwk.JWK.parse(k.toString()));
        }
        int n = 0;
        for (JsonElement el : doc.getAsJsonArray("cases")) {
            JsonObject c = el.getAsJsonObject();
            int[] pqFetches = {0};
            PqKeySource pq = kid -> {
                pqFetches[0]++;
                return RemotePqKeySource.parse(text("jwks-pq.json")).stream().filter(k -> k.kid().equals(kid)).toList();
            };
            TokenVerifier.Builder b = TokenVerifier.builder(TokenVerifierTest.testConfig())
                .audience("vectors-api").issuer("https://vectors.authfi.test")
                .keys(new ImmutableJWKSet<>(new JWKSet(keys))).pqKeys(pq);
            if (!c.get("pin").isJsonNull()) {
                b.algorithms(c.getAsJsonArray("pin").asList().stream().map(JsonElement::getAsString).toArray(String[]::new));
            }
            TokenVerifier v = b.build();
            String name = c.get("name").getAsString();
            if (c.get("valid").getAsBoolean()) {
                assertEquals("user-1", v.verify(c.get("token").getAsString()).sub(), name);
            } else {
                AuthFIException e = assertThrows(AuthFIException.class, () -> v.verify(c.get("token").getAsString()), name);
                assertEquals(401, e.getStatus(), name);
                assertEquals("token_signature_invalid", e.getCode(), name);
                if (name.contains("default_pin") || name.contains("composite_pin") || name.contains("mldsa44_pin")) {
                    assertEquals(0, pqFetches[0], name + ": refused before any key is fetched");
                }
            }
            n++;
        }
        assertEquals(13, n);
        for (JsonElement el : doc.getAsJsonArray("invalid_pins")) {
            String[] pin = el.getAsJsonObject().getAsJsonArray("pin").asList().stream().map(JsonElement::getAsString).toArray(String[]::new);
            assertThrows(IllegalArgumentException.class, () -> TokenVerifier.builder(TokenVerifierTest.testConfig()).algorithms(pin),
                el.getAsJsonObject().get("name").getAsString());
        }
    }

    @Test
    void byDefaultOnlyTheClassicalAlgorithmsAreAccepted() throws Exception {
        assertEquals(java.util.Set.of("EdDSA", "ES256", "PS256", "RS256"), TokenVerifier.DEFAULT_ALGORITHMS);
        TokenVerifier v = verifier(true);
        assertEquals("user-1", v.verify(token("es256_valid")).sub());
        assertEquals("token_signature_invalid", assertThrows(AuthFIException.class, () -> v.verify(token("composite_valid"))).getCode());
        assertEquals("token_signature_invalid", assertThrows(AuthFIException.class, () -> v.verify(token("mldsa44_valid"))).getCode());
    }

    @Test
    void anAlgorithmOutsideTheIssuersAllowListIsRefusedEvenWithAValidSignature() throws Exception {
        TokenVerifier classicalOnly = verifier(true, "ES256");
        AuthFIException e = assertThrows(AuthFIException.class, () -> classicalOnly.verify(token("composite_valid")));
        assertEquals("token_signature_invalid", e.getCode());
        assertThrows(AuthFIException.class, () -> classicalOnly.verify(token("mldsa44_valid")));
        assertEquals("user-1", classicalOnly.verify(token("es256_valid")).sub());
        TokenVerifier pureOnly = verifier(true, "ML-DSA-44");
        assertEquals("user-1", pureOnly.verify(token("mldsa44_valid")).sub());
        assertThrows(AuthFIException.class, () -> pureOnly.verify(token("composite_valid")));
    }

    @Test
    void theAllowListMustNameSupportedAlgorithms() {
        TokenVerifier.Builder b = TokenVerifier.builder(TokenVerifierTest.testConfig());
        assertThrows(IllegalArgumentException.class, b::algorithms);
        assertThrows(IllegalArgumentException.class, () -> b.algorithms("none"));
        assertThrows(IllegalArgumentException.class, () -> b.algorithms("ML-DSA-65"));
        assertThrows(IllegalArgumentException.class, () -> b.algorithms("ES256", "HS256"));
    }

    @Test
    void wycheproofMlDsa44Cases() throws Exception {
        JsonObject doc = load("kat-wycheproof-mldsa44-verify.json");
        int n = 0;
        for (JsonElement g : doc.getAsJsonArray("groups")) {
            byte[] pub = HEX.parseHex(g.getAsJsonObject().get("publicKey").getAsString());
            for (JsonElement te : g.getAsJsonObject().getAsJsonArray("tests")) {
                JsonObject t = te.getAsJsonObject();
                boolean ok = PqSignature.verify(PqSignature.ML_DSA_44, pub, HEX.parseHex(t.get("msg").getAsString()),
                    HEX.parseHex(t.get("sig").getAsString()), HEX.parseHex(t.get("ctx").getAsString()));
                boolean valid = t.get("result").getAsString().equals("valid");
                assertEquals(valid, ok, "tcId " + t.get("tcId") + " " + t.get("comment"));
                n++;
            }
        }
        assertEquals(26, n);
    }

    @Test
    void rfc10073CompositeKnownAnswer() throws Exception {
        JsonObject kat = load("kat-rfc10073-mldsa44-ed25519.json");
        Base64.Decoder b64 = Base64.getDecoder();
        byte[] pk = b64.decode(kat.get("pk").getAsString());
        byte[] m = b64.decode(kat.get("m").getAsString());
        byte[] ctx = b64.decode(kat.get("ctx").getAsString());
        byte[] s = b64.decode(kat.get("s").getAsString());
        byte[] sc = b64.decode(kat.get("sWithContext").getAsString());
        assertEquals(1344, pk.length);
        assertEquals(2484, s.length);
        assertTrue(PqSignature.verify(PqSignature.COMPOSITE, pk, m, s));
        assertTrue(PqSignature.verify(PqSignature.COMPOSITE, pk, m, sc, ctx));
        assertFalse(PqSignature.verify(PqSignature.COMPOSITE, pk, m, sc));
        assertFalse(PqSignature.verify(PqSignature.COMPOSITE, pk, m, s, ctx));
        for (int i : new int[] {0, 2419, 2420, 2483}) {
            byte[] bad = s.clone();
            bad[i] ^= 1;
            assertFalse(PqSignature.verify(PqSignature.COMPOSITE, pk, m, bad), "bit flipped at " + i);
        }
        assertFalse(PqSignature.verify(PqSignature.COMPOSITE, pk, m, Arrays.copyOf(s, 2420)));
        assertFalse(PqSignature.verify(PqSignature.COMPOSITE, pk, m, Arrays.copyOfRange(s, 2420, 2484)));
        assertFalse(PqSignature.verify(PqSignature.COMPOSITE, pk, m, s, new byte[256]));
        assertFalse(PqSignature.verify(PqSignature.COMPOSITE, Arrays.copyOf(pk, 1343), m, s));
    }

    @Test
    void kernelGeneratedKnownAnswers() throws Exception {
        JsonObject kat = load("kat-kernel-generated.json");
        JsonObject c = kat.getAsJsonObject("composite");
        byte[] cpk = HEX.parseHex(c.get("public_key").getAsString());
        byte[] msg = HEX.parseHex(c.get("message").getAsString());
        byte[] csig = HEX.parseHex(c.get("signature").getAsString());
        assertTrue(PqSignature.verify(PqSignature.COMPOSITE, cpk, msg, csig));
        csig[csig.length - 1] ^= 1;
        assertFalse(PqSignature.verify(PqSignature.COMPOSITE, cpk, msg, csig));

        JsonObject p = kat.getAsJsonObject("mldsa44");
        byte[] pk = HEX.parseHex(p.get("public_key").getAsString());
        byte[] pmsg = HEX.parseHex(p.get("message").getAsString());
        assertTrue(PqSignature.verify(PqSignature.ML_DSA_44, pk, pmsg, HEX.parseHex(p.get("signature").getAsString())));
        byte[] ctx = HEX.parseHex(p.get("ctx").getAsString());
        byte[] withCtx = HEX.parseHex(p.get("ctx_signature").getAsString());
        assertTrue(PqSignature.verify(PqSignature.ML_DSA_44, pk, pmsg, withCtx, ctx));
        assertFalse(PqSignature.verify(PqSignature.ML_DSA_44, pk, pmsg, withCtx));
        byte[] seed = HEX.parseHex(p.get("seed").getAsString());
        byte[] derived = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, seed).getPublicKeyParameters().getEncoded();
        assertArrayEquals(pk, derived);
    }

    @Test
    void acvpKeyGenerationAgrees() throws Exception {
        int n = 0;
        for (JsonElement el : load("kat-acvp-mldsa-keygen.json").getAsJsonArray("vectors")) {
            JsonObject v = el.getAsJsonObject();
            if (!v.get("alg").getAsString().equals("ML-DSA-44")) continue;
            byte[] derived = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, HEX.parseHex(v.get("seed").getAsString()))
                .getPublicKeyParameters().getEncoded();
            assertArrayEquals(HEX.parseHex(v.get("pk").getAsString()), derived, "tcId " + v.get("tcId"));
            n++;
        }
        assertTrue(n > 0);
    }

    @Test
    void keySetKeepsOnlyUsablePublicAkpKeys() throws Exception {
        String pub44 = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[1312]);
        String pubComp = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[1344]);
        String json = "{\"keys\":["
            + "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"kid\":\"a\",\"use\":\"sig\",\"pub\":\"" + pub44 + "\"},"
            + "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44-Ed25519\",\"kid\":\"b\",\"pub\":\"" + pubComp + "\"},"
            + "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"kid\":\"leak\",\"pub\":\"" + pub44 + "\",\"priv\":\"AA\"},"
            + "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"kid\":\"short\",\"pub\":\"" + pubComp.substring(0, 100) + "\"},"
            + "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"kid\":\"swapped\",\"pub\":\"" + pubComp + "\"},"
            + "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"kid\":\"big\",\"pub\":\"" + pub44 + "\"},"
            + "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"kid\":\"enc\",\"use\":\"enc\",\"pub\":\"" + pub44 + "\"},"
            + "{\"kty\":\"EC\",\"alg\":\"ES256\",\"kid\":\"ec\"}]}";
        List<PqKey> keys = RemotePqKeySource.parse(json);
        assertEquals(List.of("a", "b"), keys.stream().map(PqKey::kid).toList());
        assertThrows(IOException.class, () -> RemotePqKeySource.parse("{}"));
        assertThrows(IOException.class, () -> RemotePqKeySource.parse("not json"));
    }

    @Test
    void remoteSourceCachesRefetchesOnAnUnknownKidAtMostOncePerIntervalAndFailsClosed() throws Exception {
        long[] now = {1_000_000L};
        int[] calls = {0};
        boolean[] down = {false};
        RemotePqKeySource src = new RemotePqKeySource(() -> {
            calls[0]++;
            if (down[0]) throw new IOException("down");
            return text("jwks-pq.json");
        }, () -> now[0]);

        assertEquals(1, src.keysFor("pq-44").size());
        assertEquals(1, src.keysFor("pq-comp").size());
        assertEquals(1, calls[0]);
        assertTrue(src.keysFor("nope").isEmpty());
        assertEquals(1, calls[0], "a key set fetched moments ago is not fetched again for an unknown kid");
        now[0] += RemotePqKeySource.REFETCH_INTERVAL.toMillis();
        assertTrue(src.keysFor("nope").isEmpty());
        assertEquals(2, calls[0]);
        assertTrue(src.keysFor("nope").isEmpty());
        assertEquals(2, calls[0], "an unknown kid refetches at most once per interval");

        down[0] = true;
        now[0] += RemotePqKeySource.TTL.toMillis();
        assertEquals(1, src.keysFor("pq-44").size(), "a stale copy serves a brief outage");
        now[0] += RemotePqKeySource.STALE_LIMIT.toMillis() + RemotePqKeySource.TTL.toMillis();
        assertThrows(IOException.class, () -> src.keysFor("pq-44"), "past the stale limit it fails closed");
        now[0] += 1000;
        assertThrows(IOException.class, () -> src.keysFor("pq-44"), "and it stays closed inside the probe interval");
        now[0] += RemotePqKeySource.REFETCH_INTERVAL.toMillis();
        assertThrows(IOException.class, () -> src.keysFor("pq-44"), "and while the issuer is still down");
        down[0] = false;
        now[0] += RemotePqKeySource.REFETCH_INTERVAL.toMillis();
        assertEquals(1, src.keysFor("pq-44").size(), "and recovers once the issuer answers");

        RemotePqKeySource cold = new RemotePqKeySource(() -> {
            throw new IOException("down");
        }, () -> now[0]);
        assertThrows(IOException.class, () -> cold.keysFor("pq-44"));
        assertThrows(IOException.class, () -> cold.keysFor("pq-44"));
    }

    @Test
    void configPublishesThePqJwksNextToTheClassicalOne() {
        assertEquals("https://test.authfi.io/.well-known/jwks-pq.json", TokenVerifierTest.testConfig().pqJwksUrl());
        assertNotEquals(TokenVerifierTest.testConfig().jwksUrl(), TokenVerifierTest.testConfig().pqJwksUrl());
        assertTrue(TokenVerifier.SUPPORTED_ALGORITHMS.containsAll(Map.of("ML-DSA-44", 1, "ML-DSA-44-Ed25519", 1).keySet()));
    }
}
