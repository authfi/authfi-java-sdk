package io.authfi;

import com.google.gson.Gson;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.authfi.agent.AgentDiscovery;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.*;

/** An agent's sign-in and calls under DPoP: bound tokens, proofs per attempt, server nonces, and refusals. */
class DPoPFlowTest {

    /** What one request carried: its Authorization, its DPoP proof and its body. */
    private record Seen(String path, String authorization, String proof, String body) {
    }

    private HttpServer server;
    private String base;
    private final List<Seen> tokenRequests = new CopyOnWriteArrayList<>();
    private final List<Seen> resourceRequests = new CopyOnWriteArrayList<>();
    private volatile String tokenType = "DPoP";
    private volatile boolean bindToProofKey = true;
    private volatile boolean tokenNonce;
    private volatile boolean resourceNonce;
    private volatile boolean alwaysChallenge;
    private volatile String advertisedAlgs = "";

    @AfterEach
    void stop() {
        if (server != null) server.stop(0);
    }

    private static void answer(HttpExchange ex, int status, String body, String... headers) throws java.io.IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        for (int i = 0; i + 1 < headers.length; i += 2) ex.getResponseHeaders().add(headers[i], headers[i + 1]);
        ex.sendResponseHeaders(status, b.length);
        ex.getResponseBody().write(b);
        ex.close();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> claims(String proof) {
        return new Gson().fromJson(new String(Base64.getUrlDecoder().decode(proof.split("\\.")[1]),
            StandardCharsets.UTF_8), Map.class);
    }

    /** Unchecked, so a server handler can call it. */
    private static String thumbprintOf(String proof) {
        try {
            return JWK.parse(new Gson().toJson(SignedJWT.parse(proof).getHeader().getJWK().toJSONObject()))
                .computeThumbprint().toString();
        } catch (java.text.ParseException | com.nimbusds.jose.JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String sha256(String s) throws Exception {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.US_ASCII)));
    }

    private void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        base = "http://127.0.0.1:" + server.getAddress().getPort();
        String algs = advertisedAlgs.isEmpty() ? "" : ",\"dpop_signing_alg_values_supported\":" + advertisedAlgs;
        String as = "{\"issuer\":\"" + base + "\",\"token_endpoint\":\"" + base + "/oauth/token\","
            + "\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\"]" + algs + "}";
        server.createContext("/.well-known/oauth-authorization-server", ex -> answer(ex, 200, as));
        server.createContext("/.well-known/agent-configuration", ex -> answer(ex, 200, "{\"endpoints\":{"
            + "\"request_approval\":\"" + base + "/approvals\",\"approval\":\"" + base + "/approvals/{id}\"}}"));
        server.createContext("/oauth/token", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String proof = ex.getRequestHeaders().getFirst("DPoP");
            tokenRequests.add(new Seen("/oauth/token", ex.getRequestHeaders().getFirst("Authorization"), proof, body));
            if (proof != null && tokenNonce && (alwaysChallenge || !claims(proof).containsKey("nonce"))) {
                answer(ex, 400, "{\"error\":\"use_dpop_nonce\"}", "DPoP-Nonce", "tok-nonce-1");
                return;
            }
            String jkt = proof != null && bindToProofKey ? thumbprintOf(proof) : "someone-elses-key";
            String payload = "DPoP".equals(tokenType) ? "{\"sub\":\"agt_1\",\"cnf\":{\"jkt\":\"" + jkt + "\"}}" : "{\"sub\":\"agt_1\"}";
            String token = "e30." + Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + ".s";
            answer(ex, 200, "{\"access_token\":\"" + token + "\",\"token_type\":\"" + tokenType + "\",\"expires_in\":3600}");
        });
        server.createContext("/approvals", ex -> {
            String proof = ex.getRequestHeaders().getFirst("DPoP");
            resourceRequests.add(new Seen(ex.getRequestURI().getPath(), ex.getRequestHeaders().getFirst("Authorization"), proof, ""));
            if (proof != null && resourceNonce && (alwaysChallenge || !claims(proof).containsKey("nonce"))) {
                answer(ex, 401, "{}", "WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"", "DPoP-Nonce", "res-nonce-1");
                return;
            }
            answer(ex, 200, "{\"data\":{\"approval_id\":\"ap-1\",\"status\":\"pending\"}}");
        });
        server.start();
    }

    private HttpTransport transport() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pem = "-----BEGIN PRIVATE KEY-----\n"
            + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8)).encodeToString(pair.getPrivate().getEncoded())
            + "\n-----END PRIVATE KEY-----\n";
        var config = new AuthFIConfig("acme", null, null, null, "agt_1", null, pem, "key-1", base,
            AuthFIConfig.AuthMode.AGENT_CREDENTIALS);
        var http = new HttpTransport(config);
        http.useDiscovery(AgentDiscovery.fetch(HttpClient.newHttpClient(), base));
        return http;
    }

    private static String field(String form, String name) {
        for (String pair : form.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv[0].equals(name)) return URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
        }
        return null;
    }

    @Test
    void theMintAsksForABoundTokenAndTheCallsCarryItsProof() throws Exception {
        start();
        var http = transport();
        String token = http.agentToken();
        Seen mint = tokenRequests.get(0);
        assertNotNull(mint.proof(), "the mint carries a proof so the platform can bind the token");
        assertFalse(claims(mint.proof()).containsKey("ath"), "no access token yet");
        assertEquals("POST", claims(mint.proof()).get("htm"));
        assertEquals(base + "/oauth/token", claims(mint.proof()).get("htu"));

        http.approvalStatus("ap-1");
        Seen call = resourceRequests.get(0);
        assertEquals("DPoP " + token, call.authorization());
        Map<String, Object> c = claims(call.proof());
        assertEquals(sha256(token), c.get("ath"));
        assertEquals("GET", c.get("htm"));
        assertEquals(base + "/approvals/ap-1", c.get("htu"));
        assertEquals(thumbprintOf(mint.proof()), thumbprintOf(call.proof()), "one key for the mint and the call");
    }

    @Test
    void aCallerThatSendsItsOwnRequestSignsItAndLearnsTheNonce() throws Exception {
        resourceNonce = true;
        start();
        var http = transport();
        String url = base + "/approvals/ap-9?x=1";
        Map<String, String> first = http.agentAuthorization("get", url);
        assertTrue(first.get("Authorization").startsWith("DPoP "));
        Map<String, Object> c = claims(first.get("DPoP"));
        assertEquals(base + "/approvals/ap-9", c.get("htu"));
        assertEquals("GET", c.get("htm"));
        assertFalse(c.containsKey("nonce"));
        assertTrue(http.agentLearnNonce(url, 401, "DPoP error=\"use_dpop_nonce\"", "res-nonce-1"));
        Map<String, String> second = http.agentAuthorization("GET", url);
        assertEquals("res-nonce-1", claims(second.get("DPoP")).get("nonce"));
        assertNotEquals(c.get("jti"), claims(second.get("DPoP")).get("jti"));
        assertFalse(http.agentLearnNonce(url, 200, null, "res-nonce-2"), "a success is not a challenge");
    }

    @Test
    void aTokenNonceChallengeIsAnsweredOnceWithAFreshAssertionAndProof() throws Exception {
        tokenNonce = true;
        start();
        transport().agentToken();
        assertEquals(2, tokenRequests.size());
        assertFalse(claims(tokenRequests.get(0).proof()).containsKey("nonce"));
        assertEquals("tok-nonce-1", claims(tokenRequests.get(1).proof()).get("nonce"));
        assertNotEquals(field(tokenRequests.get(0).body(), "client_assertion"),
            field(tokenRequests.get(1).body(), "client_assertion"), "an assertion is single-use");
        assertNotEquals(claims(tokenRequests.get(0).proof()).get("jti"), claims(tokenRequests.get(1).proof()).get("jti"));
    }

    @Test
    void aServerThatKeepsChallengingIsAskedOnlyTwice() throws Exception {
        tokenNonce = true;
        alwaysChallenge = true;
        start();
        var http = transport();
        AuthFIException refused = assertThrows(AuthFIException.class, http::agentToken);
        assertEquals(400, refused.getStatus());
        assertEquals(2, tokenRequests.size(), "one try and one retry, never a loop");
    }

    @Test
    void aResourceNonceChallengeIsAnsweredOnceWithTheNewNonce() throws Exception {
        resourceNonce = true;
        start();
        var http = transport();
        http.approvalStatus("ap-1");
        assertEquals(2, resourceRequests.size());
        assertEquals("res-nonce-1", claims(resourceRequests.get(1).proof()).get("nonce"));
        assertNotEquals(claims(resourceRequests.get(0).proof()).get("jti"), claims(resourceRequests.get(1).proof()).get("jti"));
        http.approvalStatus("ap-2");
        assertEquals("res-nonce-1", claims(resourceRequests.get(2).proof()).get("nonce"), "the nonce is kept for the origin");
        assertEquals(3, resourceRequests.size());
    }

    @Test
    void aResourceThatKeepsChallengingIsRefusedAfterOneRetry() throws Exception {
        resourceNonce = true;
        alwaysChallenge = true;
        start();
        var http = transport();
        AuthFIException refused = assertThrows(AuthFIException.class, () -> http.approvalStatus("ap-1"));
        assertEquals(401, refused.getStatus());
        assertEquals(2, resourceRequests.size());
    }

    @Test
    void aTokenBoundToAKeyWeDoNotHoldIsRefusedAndNeverCached() throws Exception {
        bindToProofKey = false;
        start();
        var http = transport();
        AuthFIException refused = assertThrows(AuthFIException.class, http::agentToken);
        assertEquals("dpop_binding_mismatch", refused.getCode());
        assertThrows(AuthFIException.class, http::agentToken);
        assertEquals(2, tokenRequests.size(), "a refused token is not kept");
        assertEquals(0, resourceRequests.size());
    }

    @Test
    void aTokenThePlatformLeftUnboundStaysBearer() throws Exception {
        tokenType = "Bearer";
        start();
        var http = transport();
        String token = http.agentToken();
        http.approvalStatus("ap-1");
        Seen call = resourceRequests.get(0);
        assertEquals("Bearer " + token, call.authorization());
        assertNull(call.proof(), "no proof is sent with a Bearer token");
    }

    @Test
    void aProjectThatAcceptsNoAlgorithmWeHaveGetsNoProof() throws Exception {
        advertisedAlgs = "[\"RS256\"]";
        tokenType = "Bearer";
        start();
        transport().agentToken();
        assertNull(tokenRequests.get(0).proof());
    }

    @Test
    void aProjectThatListsOnlyEs256IsAskedWithAnEs256Proof() throws Exception {
        advertisedAlgs = "[\"ES256\"]";
        start();
        transport().agentToken();
        assertEquals("ES256", SignedJWT.parse(tokenRequests.get(0).proof()).getHeader().getAlgorithm().getName());
    }
}
