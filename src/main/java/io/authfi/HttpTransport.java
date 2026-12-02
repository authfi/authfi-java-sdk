package io.authfi;

import com.google.gson.Gson;
import io.authfi.agent.AgentDiscovery;
import io.authfi.agent.ClientAssertion;
import io.authfi.agent.InstanceSignIn;
import io.authfi.dpop.DPoP;
import io.authfi.dpop.DPoPKey;
import io.authfi.dpop.NonceCache;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** HTTP client for AuthFI API calls. */
public class HttpTransport {

    private final AuthFIConfig config;
    private final HttpClient client;
    private final Gson gson = new Gson();

    private volatile String cachedToken;
    private volatile long tokenExpiry;

    private volatile String cachedAgentToken;
    private volatile long agentTokenExpiry;
    /** The key the cached agent token is bound to; null while the token is a plain Bearer one. */
    private volatile DPoPKey agentKey;
    private final NonceCache nonces = new NonceCache();
    /** The sign-in state of this instance; null unless the agent signs in by attestation. */
    private final InstanceSignIn instance;
    private volatile Set<String> cachedAgentCapabilities = Collections.emptySet();
    /** The discovery document, read once. See AgentDiscovery for why this is not constructed. */
    private volatile AgentDiscovery discovery;

    public HttpTransport(AuthFIConfig config) {
        this.config = config;
        this.instance = config.isInstance() ? new InstanceSignIn(config.agentId(), config.instance()) : null;
        this.client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();
    }

    // === Management API — service auth (X-API-Key or client_credentials Bearer) ===

    public String get(String path) {
        return manageRequest("GET", path, null);
    }

    public String post(String path, Object body) {
        return manageRequest("POST", path, body);
    }

    public String put(String path, Object body) {
        return manageRequest("PUT", path, body);
    }

    public String delete(String path) {
        return manageRequest("DELETE", path, null);
    }

    public String patch(String path, Object body) {
        return manageRequest("PATCH", path, body);
    }

    // === End-user-context — caller passes the user's access token ===

    public String getAsUser(String userToken, String path) {
        return userRequest("GET", userToken, path, null);
    }

    public String postAsUser(String userToken, String path, Object body) {
        return userRequest("POST", userToken, path, body);
    }

    public String deleteAsUser(String userToken, String path) {
        return userRequest("DELETE", userToken, path, null);
    }

    // === Agent-context — uses cached agent token from /{tenant}/v1/agents/token ===

    public String getAsAgent(String path) {
        return agentRequest("GET", path, null);
    }

    public String postAsAgent(String path, Object body) {
        return agentRequest("POST", path, body);
    }

    // === Anonymous — no auth header ===

    public String getAnonymous(String absoluteUrl) {
        var req = HttpRequest.newBuilder()
            .uri(URI.create(absoluteUrl))
            .GET()
            .build();
        return send(req, "GET " + absoluteUrl);
    }

    public String formPostAnonymous(String absoluteUrl, Map<String, String> formParams) {
        StringBuilder body = new StringBuilder();
        boolean first = true;
        for (Map.Entry<String, String> e : formParams.entrySet()) {
            if (e.getValue() == null) continue;
            if (!first) body.append('&');
            body.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8))
                .append('=')
                .append(URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8));
            first = false;
        }
        var req = HttpRequest.newBuilder()
            .uri(URI.create(absoluteUrl))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
            .build();
        return send(req, "POST " + absoluteUrl);
    }

    // === OAuth2 — customer service identity (/{tenant}/v1/oauth/token) ===

    public String clientCredentialsToken(String... scopes) {
        if (cachedToken != null && System.currentTimeMillis() / 1000 < tokenExpiry - 60) {
            return cachedToken;
        }

        String scope = String.join(" ", scopes);
        String body = "grant_type=client_credentials"
            + "&client_id=" + URLEncoder.encode(config.clientId(), StandardCharsets.UTF_8)
            + "&client_secret=" + URLEncoder.encode(config.clientSecret(), StandardCharsets.UTF_8);
        if (!scope.isBlank()) {
            body += "&scope=" + URLEncoder.encode(scope, StandardCharsets.UTF_8);
        }

        var req = HttpRequest.newBuilder()
            .uri(URI.create(config.tokenEndpoint()))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build();

        try {
            var res = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() >= 400) {
                throw new AuthFIException("Token request failed: " + config.scrub(res.body()), res.statusCode());
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> tokenMap = gson.fromJson(res.body(), Map.class);
            cachedToken = (String) tokenMap.get("access_token");
            Number expiresIn = (Number) tokenMap.getOrDefault("expires_in", 3600);
            tokenExpiry = System.currentTimeMillis() / 1000 + expiresIn.longValue();
            return cachedToken;
        } catch (AuthFIException e) {
            throw e;
        } catch (Exception e) {
            throw new AuthFIException("Token request failed", e);
        }
    }

    public String tokenExchange(String subjectToken, String... scopes) {
        String body = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange"
            + "&subject_token=" + URLEncoder.encode(subjectToken, StandardCharsets.UTF_8)
            + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
            + "&client_id=" + URLEncoder.encode(config.clientId(), StandardCharsets.UTF_8)
            + "&client_secret=" + URLEncoder.encode(config.clientSecret(), StandardCharsets.UTF_8);
        String scope = String.join(" ", scopes);
        if (!scope.isBlank()) {
            body += "&scope=" + URLEncoder.encode(scope, StandardCharsets.UTF_8);
        }

        var req = HttpRequest.newBuilder()
            .uri(URI.create(config.tokenEndpoint()))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build();

        try {
            var res = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() >= 400) {
                throw new AuthFIException("Token exchange failed: " + config.scrub(res.body()), res.statusCode());
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> tokenMap = gson.fromJson(res.body(), Map.class);
            return (String) tokenMap.get("access_token");
        } catch (AuthFIException e) {
            throw e;
        } catch (Exception e) {
            throw new AuthFIException("Token exchange failed", e);
        }
    }

    // === AuthFI Agent Profile — agent identity (/{tenant}/v1/agents/token) ===

    /**
     * Fetch (or return cached) the agent's access token via client_credentials
     * against /{tenant}/v1/agents/token. Also populates {@link #agentCapabilities()}.
     */
    public String agentToken() {
        if (cachedAgentToken != null && System.currentTimeMillis() / 1000 < agentTokenExpiry - 60) {
            return cachedAgentToken;
        }

        if (config.agentId() == null) {
            throw new AuthFIException("agent_id is required for agent calls", 401);
        }
        if (!config.isInstance() && !config.hasAgentKey() && config.agentSecret() == null) {
            throw new AuthFIException(
                "An agent needs a credential: either an Ed25519 private key + key id "
                    + "(private_key_jwt, what the platform advertises) or, for a legacy agent, a secret. "
                    + "An agent registered with a public JWK is issued no secret.", 401);
        }

        String url = agentTokenUrl();
        DPoPKey key = DPoP.keyFor(agentDiscovery().dpopSigningAlgValuesSupported());
        if (instance != null && key == null) {
            throw new AuthFIException("This project accepts no DPoP key this process can make, so an instance "
                + "cannot sign in: its token is bound to its key.", 400, "dpop_unsupported");
        }

        try {
            HttpResponse<String> res = instance != null ? mintAsInstance(url, key) : mintWithKey(url, key);
            if (res.statusCode() >= 400) {
                throw new AuthFIException("Agent token request failed: " + config.scrub(res.body()), res.statusCode());
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> tokenMap = gson.fromJson(res.body(), Map.class);
            String accessToken = (String) tokenMap.get("access_token");
            // A token bound to a key we do not hold is refused before it is cached.
            DPoPKey bound = DPoP.boundKey((String) tokenMap.get("token_type"), accessToken, key);
            cachedAgentToken = accessToken;
            agentKey = bound;
            Number expiresIn = (Number) tokenMap.getOrDefault("expires_in", 3600);
            agentTokenExpiry = System.currentTimeMillis() / 1000 + expiresIn.longValue();

            Object caps = tokenMap.get("capabilities");
            if (caps instanceof List<?> capList) {
                cachedAgentCapabilities = Set.copyOf(
                    capList.stream().map(Object::toString).toList()
                );
            }
            return cachedAgentToken;
        } catch (AuthFIException e) {
            throw e;
        } catch (Exception e) {
            throw new AuthFIException("Agent token request failed", e);
        }
    }

    /** The token answer of a key-held agent, after a nonce challenge has been answered once. */
    private HttpResponse<String> mintWithKey(String url, DPoPKey key) throws Exception {
        HttpResponse<String> res = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            var req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(agentTokenBody(url)));
            if (key != null) {
                req.header("DPoP", key.proof("POST", url, nowSeconds(), null, nonces.get(url)));
            }
            res = client.send(req.build(), HttpResponse.BodyHandlers.ofString());
            String nonce = res.headers().firstValue(DPoP.NONCE_HEADER).orElse(null);
            nonces.remember(url, nonce);
            if (attempt == 0 && key != null && DPoP.isNonceChallenge(res.statusCode(), nonce,
                res.headers().firstValue("WWW-Authenticate").orElse(null), res.body())) {
                continue;
            }
            break;
        }
        return res;
    }

    /** The issuer an instance names: the discovery document's, else the tenant's. */
    private String instanceIssuer() {
        AgentDiscovery d = agentDiscovery();
        return d.issuer() != null ? d.issuer() : config.issuer();
    }

    /**
     * The token answer of an instance: the held attestation (a new one when it has under a minute left), a
     * proof of its key, and a DPoP proof, fresh for each attempt. A nonce challenge is answered once.
     */
    private HttpResponse<String> mintAsInstance(String url, DPoPKey key) throws Exception {
        String issuer = instanceIssuer();
        attest(key, issuer);
        HttpResponse<String> res = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            String form = "grant_type=client_credentials"
                + "&client_id=" + URLEncoder.encode(config.agentId(), StandardCharsets.UTF_8);
            var req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("DPoP", key.proof("POST", url, nowSeconds(), null, nonces.get(url)))
                .POST(HttpRequest.BodyPublishers.ofString(form));
            instance.present(key, issuer, nowSeconds()).forEach(req::header);
            res = client.send(req.build(), HttpResponse.BodyHandlers.ofString());
            String nonce = res.headers().firstValue(DPoP.NONCE_HEADER).orElse(null);
            nonces.remember(url, nonce);
            if (attempt == 0 && DPoP.isNonceChallenge(res.statusCode(), nonce,
                res.headers().firstValue("WWW-Authenticate").orElse(null), res.body())) {
                continue;
            }
            break;
        }
        if (res.statusCode() >= 400) {
            throw InstanceSignIn.observeOnly(new AuthFIException(
                "Agent token request failed: " + config.scrub(res.body()), res.statusCode(),
                InstanceSignIn.codeOf(res.body())), res.body());
        }
        return res;
    }

    /** Challenge, then attest, unless the held attestation still has a minute. The attest is never sent twice. */
    private synchronized void attest(DPoPKey key, String issuer) throws Exception {
        if (instance.reusable(key, nowSeconds(), 60) != null) return;
        String origin = DPoP.origin(issuer);
        var challenge = client.send(HttpRequest.newBuilder()
            .uri(URI.create(origin + InstanceSignIn.CHALLENGE_PATH))
            .header("Content-Type", "application/json").header("Accept", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString("{}")).build(), HttpResponse.BodyHandlers.ofString());
        String nonce = instance.parseChallenge(challenge.statusCode(), config.scrub(challenge.body()));
        String body = instance.attestBody(key, issuer, nonce, nowSeconds());
        var res = client.send(HttpRequest.newBuilder()
            .uri(URI.create(origin + InstanceSignIn.ATTEST_PATH))
            .header("Content-Type", "application/json").header("Accept", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        instance.parseAttestation(res.statusCode(), config.scrub(res.body()), key, nowSeconds());
    }

    /** The id the platform gave this instance, or null before it signed in or when the agent is not an instance. */
    public String instanceId() {
        return instance == null ? null : instance.instanceId();
    }

    /** The form body of one token attempt, with an assertion made for this attempt (each is single-use). */
    private String agentTokenBody(String url) {
        String body = "grant_type=client_credentials"
            + "&client_id=" + URLEncoder.encode(config.agentId(), StandardCharsets.UTF_8);
        if (config.hasAgentKey()) {
            // private_key_jwt. The audience is the endpoint actually posted to: the server checks it.
            String assertion = ClientAssertion.build(
                config.agentId(), url, config.agentKeyId(), config.agentPrivateKey());
            return body + "&client_assertion_type=" + URLEncoder.encode(ClientAssertion.TYPE, StandardCharsets.UTF_8)
                + "&client_assertion=" + URLEncoder.encode(assertion, StandardCharsets.UTF_8);
        }
        // Legacy: the agent's stored record decides which credential is acceptable.
        return body + "&client_secret=" + URLEncoder.encode(config.agentSecret(), StandardCharsets.UTF_8);
    }

    /**
     * The headers to send {@code method url} as the agent: {@code Authorization: DPoP <token>} with a fresh
     * proof for this attempt, or Bearer when the platform left the token unbound.
     *
     * @return the headers; make a new set for every attempt, since a proof is good once
     */
    public Map<String, String> agentAuthorization(String method, String url) {
        String token = agentToken();
        return DPoP.authorizationHeaders(token, agentKey, method, url, nowSeconds(), nonces.get(url));
    }

    /**
     * Keeps the nonce a server sent for {@code url}'s origin and says whether it refused the request for want
     * of one, so the caller sends it again once with {@link #agentAuthorization}.
     *
     * @return true when the request should be sent again with a new proof
     */
    public boolean agentLearnNonce(String url, int status, String wwwAuthenticate, String nonceHeader) {
        if (!DPoP.isNonceChallenge(status, nonceHeader, wwwAuthenticate, null)) {
            nonces.remember(url, nonceHeader);
            return false;
        }
        nonces.remember(url, nonceHeader);
        return agentKey != null;
    }

    private static long nowSeconds() {
        return System.currentTimeMillis() / 1000L;
    }

    /**
     * Sends a request as the agent: {@code DPoP <token>} with a proof of the bound key, or Bearer for a
     * token the platform left unbound. A nonce challenge is answered once with a fresh proof.
     */
    private String sendAsAgent(String method, String url, String contentType,
                               HttpRequest.BodyPublisher body, String label) {
        try {
            for (int attempt = 0; ; attempt++) {
                String token = agentToken();
                DPoPKey key = agentKey;
                var req = HttpRequest.newBuilder().uri(URI.create(url)).method(method, body);
                if (contentType != null) req.header("Content-Type", contentType);
                DPoP.authorizationHeaders(token, key, method, url, nowSeconds(), nonces.get(url))
                    .forEach(req::header);
                var res = client.send(req.build(), HttpResponse.BodyHandlers.ofString());
                String nonce = res.headers().firstValue(DPoP.NONCE_HEADER).orElse(null);
                nonces.remember(url, nonce);
                if (attempt == 0 && key != null && DPoP.isNonceChallenge(res.statusCode(), nonce,
                    res.headers().firstValue("WWW-Authenticate").orElse(null), res.body())) {
                    continue;
                }
                if (res.statusCode() >= 400) {
                    AuthFIException refused = new AuthFIException(
                        "API error (" + label + "): " + config.scrub(res.body()), res.statusCode());
                    throw instance == null ? refused : InstanceSignIn.observeOnly(refused, res.body());
                }
                return res.body();
            }
        } catch (AuthFIException e) {
            throw e;
        } catch (Exception e) {
            throw new AuthFIException("API request failed (" + label + "): " + e.getMessage(), e);
        }
    }

    /**
     * The agent token endpoint, from the platform's own discovery document.
     *
     * 0.3.0 built this URL by hand and it resolved to a 404 — the agent surface is not where a
     * tenant-and-version concatenation puts it. The document is the authority; `agentTokenEndpoint()`
     * on the config survives only as the last resort when discovery cannot be reached at all, so a
     * self-hosted deployment without the well-known path is not left with nothing.
     */
    public String agentTokenUrl() {
        AgentDiscovery d = discovery;
        if (d == null) {
            synchronized (this) {
                if (discovery == null) discovery = AgentDiscovery.fetch(client, config.issuer());
                d = discovery;
            }
        }
        return d.tokenEndpoint();
    }

    /** Test seam: use this discovery document instead of fetching the issuer's. */
    void useDiscovery(AgentDiscovery d) {
        this.discovery = d;
    }

    /** The discovery document this client is using, fetching it if it has not been read yet. */
    public AgentDiscovery agentDiscovery() {
        agentTokenUrl();
        return discovery;
    }

    /**
     * Ask for a human approval at the advertised {@code request_approval} endpoint.
     *
     * <p>The request authenticates in its body, like the token mint: a fresh {@code private_key_jwt}
     * assertion whose audience is the issuer. A key-registered agent has no secret,
     * so the secret path exists only for a legacy agent that was registered with one.
     */
    public String requestApproval(String action, Map<String, Object> context) {
        AgentDiscovery d = agentDiscovery();
        String url = d.requestApprovalEndpoint();
        if (url == null || url.isBlank()) {
            throw new AuthFIException("This deployment advertises no approval endpoint.", 501);
        }
        if (config.agentId() == null) {
            throw new AuthFIException("agent_id is required for agent calls", 401);
        }
        Map<String, Object> body = new java.util.HashMap<>();
        body.put("agent_id", config.agentId());
        body.put("requesting_action", action);
        body.put("context", context != null ? context : Map.of());
        if (instance != null) {
            // An instance holds no agent key to sign an assertion with: it presents its bound access token.
            return sendAsAgent("POST", url, "application/json",
                HttpRequest.BodyPublishers.ofString(gson.toJson(body)), "POST " + url);
        }
        if (config.hasAgentKey()) {
            body.put("client_assertion_type", ClientAssertion.TYPE);
            // The audience is the issuer: the edge rewrites the path, so the URL dialled is not the URL
            // the service sees, but the issuer is accepted as is.
            String audience = d.issuer() != null ? d.issuer() : config.issuer();
            body.put("client_assertion", ClientAssertion.build(
                config.agentId(), audience, config.agentKeyId(), config.agentPrivateKey()));
        } else if (config.agentSecret() != null) {
            body.put("client_secret", config.agentSecret());
        } else {
            throw new AuthFIException("An agent needs a private key and key id to request an approval.", 401);
        }
        var req = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body)))
            .build();
        return send(req, "POST " + url);
    }

    /** The status of an approval, read at the advertised {@code approval} endpoint with the agent's token. */
    public String approvalStatus(String approvalId) {
        String template = agentDiscovery().approvalEndpoint();
        if (template == null || template.isBlank()) {
            throw new AuthFIException("This deployment advertises no approval endpoint.", 501);
        }
        String url = template.replace("{id}", URLEncoder.encode(approvalId, StandardCharsets.UTF_8));
        return sendAsAgent("GET", url, null, HttpRequest.BodyPublishers.noBody(), "GET " + url);
    }

    /** Capabilities granted to this agent, populated as a side effect of {@link #agentToken()}. */
    public Set<String> agentCapabilities() {
        if (cachedAgentCapabilities.isEmpty() && cachedAgentToken == null) {
            agentToken();
        }
        return cachedAgentCapabilities;
    }

    // === Internal ===

    private String manageRequest(String method, String path, Object body) {
        String url = config.manageUrl() + path;
        var builder = HttpRequest.newBuilder().uri(URI.create(url));

        if (config.authMode() == AuthFIConfig.AuthMode.API_KEY) {
            builder.header("X-API-Key", config.apiKey());
        } else if (config.authMode() == AuthFIConfig.AuthMode.CLIENT_CREDENTIALS) {
            builder.header("Authorization", "Bearer " + clientCredentialsToken());
        } else {
            throw new AuthFIException(
                "Management API requires client or service mode (current mode: " + config.authMode() + ")",
                403);
        }
        builder.header("Content-Type", "application/json");

        HttpRequest.BodyPublisher publisher = body != null
            ? HttpRequest.BodyPublishers.ofString(gson.toJson(body))
            : HttpRequest.BodyPublishers.noBody();
        builder.method(method, publisher);

        return send(builder.build(), method + " " + url);
    }

    private String userRequest(String method, String userToken, String path, Object body) {
        if (userToken == null || userToken.isBlank()) {
            throw new AuthFIException("user access token is required", 401);
        }
        String url = config.v1Url() + path;
        var builder = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .header("Authorization", "Bearer " + userToken)
            .header("Content-Type", "application/json");

        HttpRequest.BodyPublisher publisher = body != null
            ? HttpRequest.BodyPublishers.ofString(gson.toJson(body))
            : HttpRequest.BodyPublishers.noBody();
        builder.method(method, publisher);

        return send(builder.build(), method + " " + url);
    }

    private String agentRequest(String method, String path, Object body) {
        String url = config.v1Url() + path;
        HttpRequest.BodyPublisher publisher = body != null
            ? HttpRequest.BodyPublishers.ofString(gson.toJson(body))
            : HttpRequest.BodyPublishers.noBody();
        return sendAsAgent(method, url, "application/json", publisher, method + " " + url);
    }

    private String send(HttpRequest req, String label) {
        try {
            var res = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() >= 400) {
                throw new AuthFIException("API error (" + label + "): " + config.scrub(res.body()), res.statusCode());
            }
            return res.body();
        } catch (AuthFIException e) {
            throw e;
        } catch (Exception e) {
            throw new AuthFIException("API request failed (" + label + "): " + e.getMessage(), e);
        }
    }
}
