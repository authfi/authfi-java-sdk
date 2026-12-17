package io.authfi.auth;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import io.authfi.AuthFIException;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** ML-DSA-87 agent tokens: opt-in, shared kernel vectors (tokens-87.json, jwks-pq-87.json). */
class MlDsa87Test {

    private static final String SET87 = "jwks-pq-87.json";

    private static List<PqKey> keys(String file, boolean accept87) throws IOException {
        return RemotePqKeySource.parse(PqVectorsTest.text(file), accept87);
    }

    private static TokenVerifier verifier(boolean optIn, boolean pqAvailable, int[] fetches) throws Exception {
        PqKeySource pq = kid -> {
            if (fetches != null) fetches[0]++;
            if (!pqAvailable) throw new IOException("the PQ JWKS is unavailable");
            return keys(SET87, optIn).stream().filter(k -> k.kid().equals(kid)).toList();
        };
        TokenVerifier.Builder b = TokenVerifier.builder(TokenVerifierTest.testConfig())
            .audience("vectors-api").issuer("https://vectors.authfi.test")
            .keys(new ImmutableJWKSet<>(JWKSet.parse(PqVectorsTest.text("jwks-classical.json"))))
            .pqKeys(pq).algorithms("ES256");
        return b.acceptMlDsa87AgentTokens(optIn).build();
    }

    private static String token(String file, String name) throws IOException {
        for (JsonElement el : PqVectorsTest.load(file).getAsJsonArray("tokens")) {
            if (el.getAsJsonObject().get("name").getAsString().equals(name)) {
                return el.getAsJsonObject().get("token").getAsString();
            }
        }
        throw new AssertionError(name);
    }

    @Test
    void everySharedVectorIsAcceptedOrRefusedAsRecordedWhenOptedIn() throws Exception {
        var tokens = PqVectorsTest.load("tokens-87.json").getAsJsonArray("tokens");
        assertEquals(22, tokens.size());
        TokenVerifier both = verifier(true, true, null);
        TokenVerifier classicalOnly = verifier(true, false, null);
        int valid = 0;
        for (JsonElement el : tokens) {
            JsonObject t = el.getAsJsonObject();
            String name = t.get("name").getAsString();
            TokenVerifier v = t.get("jwks").getAsString().equals("classical") ? classicalOnly : both;
            String tok = t.get("token").getAsString();
            if (t.get("valid").getAsBoolean()) {
                assertEquals("user-1", v.verify(tok).sub(), name);
                valid++;
            } else {
                AuthFIException e = assertThrows(AuthFIException.class, () -> v.verify(tok), name);
                assertTrue(e.getStatus() == 401 || e.getStatus() == 503, name);
            }
        }
        assertEquals(2, valid);
    }

    @Test
    void offByDefaultAValidMlDsa87TokenIsRefusedBeforeAnyKeyIsFetched() throws Exception {
        int[] fetches = {0};
        TokenVerifier v = verifier(false, true, fetches);
        AuthFIException e = assertThrows(AuthFIException.class, () -> v.verify(token("tokens-87.json", "mldsa87_valid")));
        assertEquals("token_signature_invalid", e.getCode());
        assertEquals(401, e.getStatus());
        assertEquals(0, fetches[0]);
        // The default verifier (nothing named) behaves the same.
        TokenVerifier plain = TokenVerifier.builder(TokenVerifierTest.testConfig()).audience("vectors-api")
            .issuer("https://vectors.authfi.test").pqKeys(kid -> keys(SET87, true)).build();
        assertEquals("token_signature_invalid",
            assertThrows(AuthFIException.class, () -> plain.verify(token("tokens-87.json", "mldsa87_valid"))).getCode());
    }

    @Test
    void offTheMlDsa87KeyIsNotParsedFromTheKeySetAndOnItIs() throws Exception {
        assertEquals(List.of("pq-44"), keys(SET87, false).stream().map(PqKey::kid).toList());
        assertEquals(List.of("pq-87", "pq-44"), keys(SET87, true).stream().map(PqKey::kid).toList());
        assertEquals(2592, keys(SET87, true).get(0).pub().length);
        assertEquals(1, RemotePqKeySource.parse(PqVectorsTest.text(SET87)).size());
    }

    @Test
    void theAlgorithmNameIsNotAcceptedByAlgorithmsUnlessOptedIn() {
        assertThrows(IllegalArgumentException.class,
            () -> TokenVerifier.builder(TokenVerifierTest.testConfig()).audience("a").algorithms("ML-DSA-87"));
        assertFalse(TokenVerifier.SUPPORTED_ALGORITHMS.contains("ML-DSA-87"));
        assertFalse(TokenVerifier.DEFAULT_ALGORITHMS.contains("ML-DSA-87"));
    }

    @Test
    void aWrongLengthKeyIsDroppedFromTheKeySet() throws Exception {
        PqKey k = keys(SET87, true).get(0);
        for (int len : new int[] {2591, 2593, 1312}) {
            String pub = Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(k.pub(), len));
            String doc = "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-87\",\"kid\":\"x\",\"use\":\"sig\",\"pub\":\"" + pub + "\"}]}";
            assertTrue(RemotePqKeySource.parse(doc, true).isEmpty(), "len " + len);
        }
    }

    @Test
    void theSignatureMustBeExactly4627BytesAndKeyExactly2592() throws Exception {
        String tok = token("tokens-87.json", "mldsa87_valid");
        String[] p = tok.split("\\.");
        byte[] sig = Base64.getUrlDecoder().decode(p[2]);
        byte[] in = (p[0] + "." + p[1]).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] pub = keys(SET87, true).get(0).pub();
        assertEquals(4627, sig.length);
        assertEquals(6170, p[2].length());
        assertTrue(PqSignature.verify("ML-DSA-87", pub, in, sig));
        assertFalse(PqSignature.verify("ML-DSA-87", pub, in, Arrays.copyOf(sig, 4626)));
        assertFalse(PqSignature.verify("ML-DSA-87", pub, in, Arrays.copyOf(sig, 4628)));
        assertFalse(PqSignature.verify("ML-DSA-87", Arrays.copyOf(pub, 2591), in, sig));
        // Pure ML-DSA with the empty context: a non-empty context must not verify the same signature.
        assertFalse(PqSignature.verify("ML-DSA-87", pub, in, sig, new byte[] {1}));
    }

    @Test
    void anMlDsa87KeyNeverVerifiesAnMlDsa44TokenAndTheReverse() throws Exception {
        PqKey k87 = keys(SET87, true).get(0);
        PqKey k44 = keys(SET87, true).get(1);
        // An ML-DSA-44 token whose kid resolves only to the ML-DSA-87 key.
        PqKeySource only87 = kid -> List.of(new PqKey("pq-44", k87.alg(), k87.pub()));
        TokenVerifier v = TokenVerifier.builder(TokenVerifierTest.testConfig()).audience("vectors-api")
            .issuer("https://vectors.authfi.test").pqKeys(only87).algorithms("ML-DSA-44")
            .acceptMlDsa87AgentTokens(true).build();
        assertEquals("token_key_unknown",
            assertThrows(AuthFIException.class, () -> v.verify(token("tokens.json", "mldsa44_valid"))).getCode());
        // An ML-DSA-87 token whose kid resolves only to the ML-DSA-44 key.
        PqKeySource only44 = kid -> List.of(new PqKey("pq-87", k44.alg(), k44.pub()));
        TokenVerifier w = TokenVerifier.builder(TokenVerifierTest.testConfig()).audience("vectors-api")
            .issuer("https://vectors.authfi.test").pqKeys(only44).acceptMlDsa87AgentTokens(true).build();
        assertEquals("token_key_unknown",
            assertThrows(AuthFIException.class, () -> w.verify(token("tokens-87.json", "mldsa87_valid"))).getCode());
        // And a composite token never verifies under the ML-DSA-87 key.
        PqKeySource only87c = kid -> List.of(new PqKey("pq-comp", k87.alg(), k87.pub()));
        TokenVerifier c = TokenVerifier.builder(TokenVerifierTest.testConfig()).audience("vectors-api")
            .issuer("https://vectors.authfi.test").pqKeys(only87c).algorithms("ML-DSA-44-Ed25519")
            .acceptMlDsa87AgentTokens(true).build();
        assertEquals("token_key_unknown",
            assertThrows(AuthFIException.class, () -> c.verify(token("tokens.json", "composite_valid"))).getCode());
    }

    @Test
    void aClassicalKeyUnderTheSameKidIsNeverUsedForAnMlDsa87Token() throws Exception {
        var ec = new ECKeyGenerator(Curve.P_256).keyID("pq-87").generate();
        TokenVerifier v = TokenVerifier.builder(TokenVerifierTest.testConfig()).audience("vectors-api")
            .issuer("https://vectors.authfi.test").keys(new ImmutableJWKSet<>(new JWKSet(ec)))
            .pqKeys(kid -> List.of()).acceptMlDsa87AgentTokens(true).build();
        AuthFIException e = assertThrows(AuthFIException.class, () -> v.verify(token("tokens-87.json", "mldsa87_valid")));
        assertEquals("token_key_unknown", e.getCode());
    }

    @Test
    void theOptedInVerifierStillRefusesAnUnnamedMlDsa44Token() throws Exception {
        TokenVerifier v = verifier(true, true, null);
        assertEquals("token_signature_invalid",
            assertThrows(AuthFIException.class, () -> v.verify(token("tokens-87.json", "mldsa44_not_on_the_allow_list"))).getCode());
    }

    @Test
    void theOptInReachesTheRemoteKeySourceTheVerifierBuilds() throws Exception {
        String doc = PqVectorsTest.text(SET87);
        var server = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/jwks-pq.json", ex -> {
            byte[] body = doc.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/jwks-pq.json";
            String tok = token("tokens-87.json", "mldsa87_valid");
            for (boolean on : new boolean[] {true, false}) {
                TokenVerifier v = TokenVerifier.builder(TokenVerifierTest.testConfig()).audience("vectors-api")
                    .issuer("https://vectors.authfi.test").pqJwksUrl(url).acceptMlDsa87AgentTokens(on).build();
                if (on) {
                    assertEquals("user-1", v.verify(tok).sub());
                } else {
                    assertEquals("token_signature_invalid", assertThrows(AuthFIException.class, () -> v.verify(tok)).getCode());
                }
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theRemoteKeySourceHonoursTheOptIn() throws Exception {
        String doc = PqVectorsTest.text(SET87);
        assertEquals(1, new RemotePqKeySource(() -> doc, () -> 0L, false).keysFor("pq-44").size());
        assertTrue(new RemotePqKeySource(() -> doc, () -> 0L, false).keysFor("pq-87").isEmpty());
        assertEquals(1, new RemotePqKeySource(() -> doc, () -> 0L, true).keysFor("pq-87").size());
    }
}
