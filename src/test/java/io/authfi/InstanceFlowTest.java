package io.authfi;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.authfi.agent.AgentDiscovery;
import io.authfi.agent.Configuration;
import io.authfi.agent.Evidence;
import io.authfi.agent.InstanceSettings;
import io.authfi.dpop.DPoP;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.*;

/** An instance of a workload-bound agent signs in: challenge, attest, attested token request, bound calls. */
class InstanceFlowTest {

    private static final String DIGEST = "sha256:" + "b".repeat(64);
    private static final Gson GSON = new Gson();

    private record Seen(String path, Map<String, String> headers, String body) {
    }

    @TempDir
    Path dir;

    private HttpServer server;
    private String base;
    private final List<Seen> challenges = new CopyOnWriteArrayList<>();
    private final List<Seen> attests = new CopyOnWriteArrayList<>();
    private final List<Seen> tokens = new CopyOnWriteArrayList<>();
    private final List<Seen> calls = new CopyOnWriteArrayList<>();
    private volatile String attestedAgent = "agt_1";
    private volatile boolean attestToOtherKey;
    private volatile long attestLifetime = 600;
    private volatile String instanceId = "inst_" + "0".repeat(32);
    private volatile int attestStatus = 200;
    private volatile int tokenStatus = 200;
    private volatile String tokenError = "";
    private volatile String lastAttestation;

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

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static Map<String, String> headersOf(HttpExchange ex) {
        Map<String, String> h = new java.util.HashMap<>();
        ex.getRequestHeaders().forEach((k, v) -> h.put(k.toLowerCase(java.util.Locale.ROOT), v.get(0)));
        return h;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> claims(String jwt) {
        return GSON.fromJson(new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8), Map.class);
    }

    /** The public key a DPoP proof carries. Unchecked, so a server handler can call it. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> proofKey(String proof) {
        try {
            return GSON.fromJson(GSON.toJson(SignedJWT.parse(proof).getHeader().getJWK().toJSONObject()), Map.class);
        } catch (java.text.ParseException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Verifies a JWS under the Ed25519 key it was made with (named in {@code jwk}). */
    private static void assertSignedBy(String jws, Map<String, Object> jwk) throws Exception {
        OctetKeyPair key = (OctetKeyPair) JWK.parse(GSON.toJson(jwk));
        assertTrue(SignedJWT.parse(jws).verify(new Ed25519Verifier(key)), "signed by the instance key");
    }

    private void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        base = "http://127.0.0.1:" + server.getAddress().getPort();
        String as = "{\"issuer\":\"" + base + "\",\"token_endpoint\":\"" + base + "/oauth/token\","
            + "\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\"]}";
        server.createContext("/.well-known/oauth-authorization-server", ex -> answer(ex, 200, as));
        server.createContext("/.well-known/agent-configuration", ex -> answer(ex, 200, "{\"endpoints\":{"
            + "\"request_approval\":\"" + base + "/approvals\",\"approval\":\"" + base + "/approvals/{id}\"}}"));
        server.createContext("/apis/regional/v1/ai/agents/attest/challenge", ex -> {
            challenges.add(new Seen(ex.getRequestURI().getPath(), headersOf(ex), new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            answer(ex, 200, "{\"nonce\":\"nonce-1\"}");
        });
        server.createContext("/apis/regional/v1/ai/agents/attest", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            attests.add(new Seen(ex.getRequestURI().getPath(), headersOf(ex), body));
            if (attestStatus != 200) {
                answer(ex, attestStatus, "{\"error\":\"unauthorized\"}");
                return;
            }
            JsonObject req = GSON.fromJson(body, JsonObject.class);
            Map<String, Object> jwk = GSON.fromJson(req.get("instance_key"), Map.class);
            Map<String, Object> cnfJwk = attestToOtherKey ? Map.of("kty", "OKP", "crv", "Ed25519", "x", "AAAA") : jwk;
            long now = System.currentTimeMillis() / 1000;
            String header = "{\"typ\":\"oauth-client-attestation+jwt\",\"alg\":\"EdDSA\"}";
            String payload = GSON.toJson(Map.of("sub", attestedAgent, "iat", now, "exp", now + attestLifetime,
                "cnf", Map.of("jwk", cnfJwk), "authfi_instance", Map.of("instance_id", instanceId)));
            lastAttestation = b64(header) + "." + b64(payload) + ".sig";
            answer(ex, 200, "{\"attestation\":\"" + lastAttestation + "\"}");
        });
        server.createContext("/oauth/token", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            Map<String, String> h = headersOf(ex);
            tokens.add(new Seen("/oauth/token", h, body));
            if (tokenStatus != 200) {
                answer(ex, tokenStatus, tokenError);
                return;
            }
            String jkt = DPoP.jwkThumbprint(proofKey(h.get("dpop")));
            String payload = "{\"sub\":\"agt_1\",\"cnf\":{\"jkt\":\"" + jkt + "\"}}";
            String token = "e30." + b64(payload) + ".s";
            answer(ex, 200, "{\"access_token\":\"" + token + "\",\"token_type\":\"DPoP\",\"expires_in\":3600}");
        });
        server.createContext("/approvals", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            calls.add(new Seen(ex.getRequestMethod() + " " + ex.getRequestURI().getPath(), headersOf(ex), body));
            answer(ex, ex.getRequestMethod().equals("POST") ? 202 : 200,
                "{\"data\":{\"approval_id\":\"ap-1\",\"status\":\"pending\",\"expires_at\":\"2030-01-01T00:00:00Z\"}}");
        });
        server.start();
    }

    private Path evidence() throws Exception {
        Path f = dir.resolve("token-" + System.nanoTime());
        Files.writeString(f, "e30." + b64("{\"aud\":[\"" + base + "\"]}") + ".s");
        return f;
    }

    private HttpTransport transport(Configuration config, Path evidenceFile) throws Exception {
        var settings = new InstanceSettings(new Evidence("k8s", evidenceFile.toString()), config, DIGEST);
        var cfg = new AuthFIConfig("acme", null, null, null, "agt_1", null, null, null, base,
            AuthFIConfig.AuthMode.AGENT_CREDENTIALS, settings);
        var http = new HttpTransport(cfg);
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
    @SuppressWarnings("unchecked")
    void anInstanceSignsInWithNoKeyOfItsOwnAndItsTokenIsBound() throws Exception {
        start();
        var http = transport(new Configuration(4, DIGEST), evidence());
        String token = http.agentToken();

        assertEquals(1, challenges.size());
        JsonObject attest = GSON.fromJson(attests.get(0).body(), JsonObject.class);
        assertEquals("agt_1", attest.get("agent_id").getAsString());
        assertEquals("k8s", attest.getAsJsonObject("evidence").get("kind").getAsString());
        assertEquals(4, attest.getAsJsonObject("config").get("version").getAsLong());
        assertEquals(DIGEST, attest.getAsJsonObject("config").get("digest").getAsString());
        assertEquals(DIGEST, attest.get("image_digest").getAsString());
        Map<String, Object> jwk = GSON.fromJson(attest.get("instance_key"), Map.class);
        Map<String, Object> proof = claims(attest.get("proof").getAsString());
        assertEquals("nonce-1", proof.get("nonce"));
        assertEquals("agt_1", proof.get("agent_id"));
        assertEquals(base, proof.get("aud"));
        assertSignedBy(attest.get("proof").getAsString(), jwk);
        assertEquals("authfi-instance-proof+jwt", SignedJWT.parse(attest.get("proof").getAsString()).getHeader().getType().getType());

        Seen mint = tokens.get(0);
        assertEquals(lastAttestation, mint.headers().get("oauth-client-attestation"));
        String pop = mint.headers().get("oauth-client-attestation-pop");
        assertSignedBy(pop, jwk);
        assertEquals("oauth-client-attestation-pop+jwt", SignedJWT.parse(pop).getHeader().getType().getType());
        assertEquals("agt_1", claims(pop).get("iss"));
        assertEquals(base, claims(pop).get("aud"));
        assertNotNull(mint.headers().get("dpop"));
        assertEquals("client_credentials", field(mint.body(), "grant_type"));
        assertEquals("agt_1", field(mint.body(), "client_id"));
        assertNull(field(mint.body(), "client_assertion"), "an instance signs no assertion");
        assertNull(field(mint.body(), "client_secret"));
        assertEquals("inst_" + "0".repeat(32), http.instanceId());

        http.approvalStatus("ap-1");
        assertEquals("DPoP " + token, calls.get(0).headers().get("authorization"));
    }

    @Test
    void anApprovalIsOpenedWithTheBoundTokenAndNoAssertion() throws Exception {
        start();
        var http = transport(new Configuration(4, DIGEST), evidence());
        http.requestApproval("send_email", Map.of("to", "x"));
        Seen post = calls.get(0);
        assertEquals("POST /approvals", post.path());
        assertTrue(post.headers().get("authorization").startsWith("DPoP "));
        assertNotNull(post.headers().get("dpop"));
        assertFalse(post.body().contains("client_assertion"));
        assertTrue(post.body().contains("\"agent_id\":\"agt_1\""));
    }

    @Test
    void anInstanceThatAsksToBeObservedNamesNoVersion() throws Exception {
        start();
        var http = transport(Configuration.observe(), evidence());
        http.agentToken();
        JsonObject config = GSON.fromJson(attests.get(0).body(), JsonObject.class).getAsJsonObject("config");
        assertEquals(0, config.get("version").getAsLong());
        assertEquals("", config.get("digest").getAsString());
    }

    @Test
    void aRefusedAttestationSaysWhatToCheckAndIsNotRetried() throws Exception {
        attestStatus = 401;
        start();
        var http = transport(new Configuration(4, DIGEST), evidence());
        AuthFIException e = assertThrows(AuthFIException.class, http::agentToken);
        assertEquals(401, e.getStatus());
        assertTrue(e.getMessage().contains("agent.attest.refused"));
        assertEquals(1, attests.size(), "the evidence works once: the attest is never sent twice");
        assertEquals(0, tokens.size());
    }

    @Test
    void aRefusedObserverIsToldToAskForAWindow() throws Exception {
        attestStatus = 401;
        start();
        var http = transport(Configuration.observe(), evidence());
        AuthFIException e = assertThrows(AuthFIException.class, http::agentToken);
        assertTrue(e.getMessage().contains("observation window"));
    }

    @Test
    void anObserverTheGatewayRefusesToActForAPersonIsToldToGetAVersionApproved() throws Exception {
        tokenStatus = 403;
        tokenError = "{\"error\":\"observe_only_instance\",\"error_description\":\"admitted only to be observed\"}";
        start();
        var http = transport(Configuration.observe(), evidence());
        AuthFIException e = assertThrows(AuthFIException.class, http::agentToken);
        assertEquals("observe_only_instance", e.getCode());
        assertTrue(e.getMessage().contains("Approve a configuration version"));
    }

    @Test
    void anAttestationForAnotherAgentIsRefused() throws Exception {
        attestedAgent = "agt_other";
        start();
        var http = transport(new Configuration(4, DIGEST), evidence());
        AuthFIException e = assertThrows(AuthFIException.class, http::agentToken);
        assertTrue(e.getMessage().contains("not agt_1"));
        assertEquals(0, tokens.size());
    }

    @Test
    void anAttestationBoundToAnotherKeyIsRefused() throws Exception {
        attestToOtherKey = true;
        start();
        var http = transport(new Configuration(4, DIGEST), evidence());
        AuthFIException e = assertThrows(AuthFIException.class, http::agentToken);
        assertTrue(e.getMessage().contains("different key"));
        assertEquals(0, tokens.size());
    }

    @Test
    void anAttestationThatLivesTooLongOrNamesNoInstanceIsRefused() throws Exception {
        attestLifetime = 901;
        start();
        assertTrue(assertThrows(AuthFIException.class,
            () -> transport(new Configuration(4, DIGEST), evidence()).agentToken()).getMessage().contains("longer than 900"));
        attestLifetime = 600;
        instanceId = "inst_short";
        assertTrue(assertThrows(AuthFIException.class,
            () -> transport(new Configuration(4, DIGEST), evidence()).agentToken()).getMessage().contains("instance_id"));
    }

    @Test
    void evidenceForAnotherAudienceIsRefusedBeforeAnythingIsAttested() throws Exception {
        start();
        Path wrong = dir.resolve("wrong");
        Files.writeString(wrong, "e30." + b64("{\"aud\":[\"https://elsewhere.example\"]}") + ".s");
        var http = transport(new Configuration(4, DIGEST), wrong);
        AuthFIException e = assertThrows(AuthFIException.class, http::agentToken);
        assertTrue(e.getMessage().contains("not " + base));
        assertEquals(0, attests.size());
    }

    @Test
    void evidenceThatCannotBeReadIsRefusedByName() throws Exception {
        start();
        var http = transport(new Configuration(4, DIGEST), dir.resolve("missing"));
        AuthFIException e = assertThrows(AuthFIException.class, http::agentToken);
        assertTrue(e.getMessage().contains("missing"));
        assertEquals(0, attests.size());
    }

    @Test
    void aServiceAccountTokenThatHasNotRotatedIsNotUsedTwice() throws Exception {
        start();
        Path file = evidence();
        var settings = new InstanceSettings(new Evidence("k8s", file.toString()), new Configuration(4, DIGEST), null);
        var signIn = new io.authfi.agent.InstanceSignIn("agt_1", settings);
        var key = DPoP.runKey("EdDSA");
        signIn.attestBody(key, base, "n", 1L);
        AuthFIException e = assertThrows(AuthFIException.class, () -> signIn.attestBody(key, base, "n", 1L));
        assertTrue(e.getMessage().contains("has not rotated"));
    }

    @Test
    void theBuilderSignsAnInstanceInFromTheEnvironmentWithNoKey() throws Exception {
        start();
        Path file = evidence();
        AuthFI agent = AuthFI.agent().fromEnv(Map.of(
            "AUTHFI_TENANT", "acme", "AUTHFI_AGENT_ID", "agt_1", "AUTHFI_BASE_URL", base,
            "AUTHFI_SERVICE_ACCOUNT_TOKEN_FILE", file.toString(),
            "AUTHFI_CONFIG_VERSION", "4", "AUTHFI_CONFIG_DIGEST", DIGEST)).build();
        assertNotNull(agent.agentAuth());
        // The builder asked for no key: the default constructor path must not demand one.
    }

    @Test
    void theBuilderRefusesAnInstanceThatNamesNoConfiguration() {
        AuthFIException e = assertThrows(AuthFIException.class, () -> AuthFI.agent().fromEnv(Map.of(
            "AUTHFI_TENANT", "acme", "AUTHFI_AGENT_ID", "agt_1",
            "AUTHFI_SERVICE_ACCOUNT_TOKEN_FILE", "/definitely/missing")));
        assertTrue(e.getMessage().contains("AUTHFI_CONFIG_VERSION"));
    }

    @Test
    void theBuilderStillRefusesAnAgentWithNoCredentialAtAll() {
        // A runner that is itself a pod has a service-account token at the default path, which is evidence.
        org.junit.jupiter.api.Assumptions.assumeFalse(Files.exists(Path.of(Evidence.K8S_TOKEN_PATH)));
        assertThrows(IllegalArgumentException.class,
            () -> AuthFI.agent().fromEnv(Map.of("AUTHFI_TENANT", "acme", "AUTHFI_AGENT_ID", "agt_1")).build());
    }
}
