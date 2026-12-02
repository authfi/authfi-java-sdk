package io.authfi.agent;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonElement;
import io.authfi.AuthFIException;
import io.authfi.dpop.DPoP;
import io.authfi.dpop.DPoPKey;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The wire of an agent instance's sign-in, with no network: a challenge, an attestation, and the attested
 * token request.
 *
 * <p>An instance is one execution of an agent. It makes a key in memory, shows the platform where it runs
 * (evidence), receives an instance attestation (at most 15 minutes) and presents it at the token endpoint
 * with a proof of the same key and a DPoP proof. The attestation is signed by the platform; this class checks
 * only what a client can check: that it names this agent and this key.
 */
public final class InstanceSignIn {

    /** Where an instance asks for a challenge, relative to the project's API origin. */
    public static final String CHALLENGE_PATH = "/apis/regional/v1/ai/agents/attest/challenge";
    /** Where an instance is attested, relative to the project's API origin. */
    public static final String ATTEST_PATH = "/apis/regional/v1/ai/agents/attest";
    /** The header that carries the attestation to the token endpoint. */
    public static final String ATTESTATION_HEADER = "OAuth-Client-Attestation";
    /** The header that carries the proof of the attested key. */
    public static final String POP_HEADER = "OAuth-Client-Attestation-PoP";
    /** The error codes of an instance admitted only to be observed. */
    public static final Set<String> OBSERVE_ONLY_CODES = Set.of("observe_only_instance", "unauthorized_client");

    static final String ATTESTATION_TYP = "oauth-client-attestation+jwt";
    static final String POP_TYP = "oauth-client-attestation-pop+jwt";
    static final String PROOF_TYP = "authfi-instance-proof+jwt";
    static final long MAX_LIFETIME_SECONDS = 900;
    static final long POP_LIFETIME_SECONDS = 60;

    private static final Pattern INSTANCE_ID = Pattern.compile("inst_[0-9a-f]{32}");
    private static final Gson GSON = new Gson();
    private static final String REFUSED = "The platform refuses every failed sign-in the same way. Its reason is on "
        + "the audit tape (agent.attest.refused): the binding of the agent's workload, the evidence kind, a "
        + "service-account token used once or older than 600 seconds, the approved configuration version and "
        + "digest, and a pod the cluster does not report running are the causes to check.";
    private static final String OBSERVE_REFUSED = "This instance asked to be observed, which the platform admits "
        + "only while a person has an observation window open for the agent: ask a person to open one in the "
        + "console, or set AUTHFI_CONFIG_VERSION and AUTHFI_CONFIG_DIGEST. The platform's own reason is on the "
        + "audit tape (agent.attest.refused).";
    private static final String UNAVAILABLE = "The platform could not decide just now. Sign in again: the SDK asks "
        + "for a new challenge, and a service-account token that may have been spent needs the pod to have "
        + "rotated to a fresh one.";
    private static final String OBSERVE_ONLY_FIX = "Approve a configuration version for the agent in the console, "
        + "then run the instance with AUTHFI_CONFIG_VERSION and AUTHFI_CONFIG_DIGEST set.";

    /**
     * An instance attestation. {@link #toString()} leaves the token out.
     *
     * @param token the compact JWT
     * @param instanceId the id the platform gave this instance
     * @param expiresAt epoch seconds
     * @param keyThumbprint the thumbprint of the instance key it names
     */
    public record Attestation(String token, String instanceId, long expiresAt, String keyThumbprint) {
        @Override
        public String toString() {
            return "Attestation[instanceId=" + instanceId + ", expiresAt=" + expiresAt + "]";
        }
    }

    private final String agentId;
    private final InstanceSettings settings;
    private volatile Attestation held;
    private volatile String lastEvidence;

    /**
     * Makes the sign-in state of one instance of {@code agentId}.
     *
     * @param agentId the agent ({@code agt_...})
     * @param settings where it runs and the configuration it names
     */
    public InstanceSignIn(String agentId, InstanceSettings settings) {
        this.agentId = agentId;
        this.settings = settings;
    }

    /** The configuration this instance names. */
    public Configuration config() {
        return settings.config();
    }

    /** The id the platform gave this instance, or null before it has signed in. */
    public String instanceId() {
        Attestation a = held;
        return a == null ? null : a.instanceId();
    }

    /**
     * The held attestation when it names {@code key} and has more than {@code skewSeconds} left, else null.
     *
     * @return the attestation, or null
     */
    public Attestation reusable(DPoPKey key, long nowSeconds, long skewSeconds) {
        Attestation a = held;
        return a != null && a.keyThumbprint().equals(key.thumbprint()) && a.expiresAt() - nowSeconds > skewSeconds
            ? a : null;
    }

    /**
     * The nonce a challenge answered.
     *
     * @throws AuthFIException the platform's refusal, or an answer with no nonce
     */
    public String parseChallenge(int status, String body) {
        if (status != 200) throw refusal(status, body, "the attestation challenge", false);
        JsonObject o = object(body, "the attestation challenge");
        JsonElement nonce = o.get("nonce");
        if (nonce == null || !nonce.isJsonPrimitive() || nonce.getAsString().isEmpty()) {
            throw new AuthFIException("the attestation challenge answered no nonce", 502, "invalid_response");
        }
        return nonce.getAsString();
    }

    /**
     * The JSON body that asks to be attested: the agent, the evidence, the instance key, the configuration,
     * and a proof of the key over the challenge.
     *
     * @param issuer the project's issuer (the proof's audience)
     * @param nonce the challenge
     * @return the JSON text
     * @throws AuthFIException when the evidence cannot be read or is not for this project
     */
    public String attestBody(DPoPKey key, String issuer, String nonce, long nowSeconds) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("nonce", nonce);
        claims.put("agent_id", agentId);
        claims.put("aud", issuer);
        claims.put("iat", nowSeconds);
        claims.put("jti", UUID.randomUUID().toString());
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("kind", settings.evidence().kind());
        evidence.put("token", evidenceToken(issuer));
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("version", settings.config().version());
        config.put("digest", settings.config().digest());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("agent_id", agentId);
        body.put("evidence", evidence);
        body.put("instance_key", key.publicJwk());
        body.put("config", config);
        body.put("proof", key.signJwt(claims, PROOF_TYP));
        if (settings.imageDigest() != null) body.put("image_digest", settings.imageDigest());
        return GSON.toJson(body);
    }

    private synchronized String evidenceToken(String issuer) {
        Path path = Path.of(settings.evidence().path());
        String token;
        try {
            token = Files.readString(path, StandardCharsets.UTF_8).trim();
        } catch (IOException e) {
            throw new AuthFIException("Cannot read the evidence file " + path + " (" + e.getMessage() + "). On "
                + "Kubernetes project a service-account token there (audience " + DPoP.origin(issuer)
                + ", expirationSeconds 600), or set AUTHFI_SERVICE_ACCOUNT_TOKEN_FILE to where it is.", 400);
        }
        if (token.isEmpty()) {
            throw new AuthFIException("The evidence file " + path + " is empty", 400);
        }
        JsonObject claims;
        try {
            claims = GSON.fromJson(new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]),
                StandardCharsets.UTF_8), JsonObject.class);
        } catch (RuntimeException e) {
            throw new AuthFIException(path + " does not hold a service-account JWT", 400);
        }
        if (claims == null) throw new AuthFIException(path + " does not hold a service-account JWT", 400);
        Set<String> accepted = Set.of(DPoP.origin(issuer), issuer);
        java.util.Set<String> audiences = new java.util.HashSet<>();
        JsonElement aud = claims.get("aud");
        if (aud != null && aud.isJsonPrimitive()) audiences.add(aud.getAsString());
        if (aud != null && aud.isJsonArray()) aud.getAsJsonArray().forEach(a -> audiences.add(a.getAsString()));
        if (audiences.stream().noneMatch(accepted::contains)) {
            throw new AuthFIException("The service-account token in " + path + " is for "
                + (audiences.isEmpty() ? "no audience" : audiences) + ", not " + DPoP.origin(issuer)
                + ". Project one with audience " + DPoP.origin(issuer) + ".", 400);
        }
        if (token.equals(lastEvidence)) {
            throw new AuthFIException("The service-account token in " + path + " has not rotated since it was used, "
                + "and it works once. Project it with expirationSeconds: 600 so the kubelet renews it every 8 "
                + "minutes.", 400);
        }
        lastEvidence = token;
        return token;
    }

    /**
     * The attestation an attest answer carries, after the checks a client can make, kept as the held one.
     *
     * @throws AuthFIException the platform's refusal, or an attestation for another agent, another key, with
     *         no instance id, longer than 15 minutes or already expired
     */
    public Attestation parseAttestation(int status, String body, DPoPKey key, long nowSeconds) {
        if (status != 200) throw refusal(status, body, "the instance attestation", settings.config().isObserve());
        JsonElement raw = object(body, "the instance attestation").get("attestation");
        if (raw == null || !raw.isJsonPrimitive() || raw.getAsString().isEmpty()) {
            throw new AuthFIException("the attest route answered no attestation", 502, "invalid_response");
        }
        String token = raw.getAsString();
        JsonObject header;
        JsonObject claims;
        try {
            String[] parts = token.split("\\.");
            header = GSON.fromJson(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8), JsonObject.class);
            claims = GSON.fromJson(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8), JsonObject.class);
        } catch (RuntimeException e) {
            throw new AuthFIException("the attestation is not a JWT", 502, "invalid_response");
        }
        String problem = problem(header, claims, key.thumbprint(), nowSeconds);
        if (problem != null) throw new AuthFIException("the attestation " + problem, 502, "invalid_response");
        long exp = claims.get("exp").getAsLong();
        String instanceId = claims.getAsJsonObject("authfi_instance").get("instance_id").getAsString();
        held = new Attestation(token, instanceId, exp, key.thumbprint());
        return held;
    }

    private String problem(JsonObject header, JsonObject claims, String thumbprint, long now) {
        if (header == null || claims == null) return "is not a JWT";
        String typ = str(header.get("typ"));
        if (!ATTESTATION_TYP.equals(typ)) return "has typ '" + typ + "', not " + ATTESTATION_TYP;
        if (!agentId.equals(str(claims.get("sub")))) return "is for '" + str(claims.get("sub")) + "', not " + agentId;
        JsonElement cnf = claims.get("cnf");
        String named = null;
        if (cnf != null && cnf.isJsonObject() && cnf.getAsJsonObject().get("jwk") != null
            && cnf.getAsJsonObject().get("jwk").isJsonObject()) {
            @SuppressWarnings("unchecked")
            Map<String, Object> jwk = GSON.fromJson(cnf.getAsJsonObject().get("jwk"), Map.class);
            named = DPoP.jwkThumbprint(jwk);
        }
        if (!thumbprint.equals(named)) return "is bound to a different key than this instance's";
        JsonElement inst = claims.get("authfi_instance");
        if (inst == null || !inst.isJsonObject()
            || !INSTANCE_ID.matcher(String.valueOf(str(inst.getAsJsonObject().get("instance_id")))).matches()) {
            return "names no instance_id (inst_ and 32 hex digits)";
        }
        long iat;
        long exp;
        try {
            iat = claims.get("iat").getAsLong();
            exp = claims.get("exp").getAsLong();
        } catch (RuntimeException e) {
            return "has no lifetime";
        }
        if (exp - iat > MAX_LIFETIME_SECONDS) return "lives longer than " + MAX_LIFETIME_SECONDS + " seconds";
        if (exp <= now) return "has already expired (is the clock right?)";
        return null;
    }

    /**
     * The two headers that present the held attestation at the token endpoint, with a new proof of the key.
     *
     * @param issuer the project's issuer (the proof's audience)
     * @throws AuthFIException when the instance has not been attested
     */
    public Map<String, String> present(DPoPKey key, String issuer, long nowSeconds) {
        Attestation a = held;
        if (a == null) throw new AuthFIException("The instance has not been attested; sign in first", 401);
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", agentId);
        claims.put("aud", issuer);
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("iat", nowSeconds);
        claims.put("exp", nowSeconds + POP_LIFETIME_SECONDS);
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put(ATTESTATION_HEADER, a.token());
        headers.put(POP_HEADER, key.signJwt(claims, POP_TYP));
        return headers;
    }

    /**
     * The platform's refusal of a challenge or an attest, with what to check appended to the two answers the
     * route gives (401 and 503).
     *
     * @param body the answer, already scrubbed of secrets
     * @param observe true when the instance named no version
     * @return the exception to throw
     */
    public static AuthFIException refusal(int status, String body, String what, boolean observe) {
        String hint = status == 401 ? (observe ? OBSERVE_REFUSED : REFUSED) : status == 503 ? UNAVAILABLE : null;
        String text = what + " was refused (HTTP " + status + "): " + body + (hint == null ? "" : ". " + hint);
        return new AuthFIException(text, status, codeOf(body));
    }

    /**
     * {@code error} with the fix appended when it is the refusal of an instance admitted only to be observed:
     * a 403 whose code is {@code observe_only_instance}, or {@code unauthorized_client} saying so.
     *
     * @return the error with the fix, or {@code error} itself
     */
    public static AuthFIException observeOnly(AuthFIException error, String body) {
        String code = error.getCode() != null ? error.getCode() : codeOf(body);
        if (error.getStatus() != 403 || code == null || !OBSERVE_ONLY_CODES.contains(code)) return error;
        if ("unauthorized_client".equals(code) && (body == null || !body.contains("observed"))) return error;
        return new AuthFIException(error.getMessage() + ". " + OBSERVE_ONLY_FIX, 403, code);
    }

    /** The {@code error} (or {@code code}) member of a JSON answer, or null. */
    public static String codeOf(String body) {
        try {
            JsonObject o = GSON.fromJson(body, JsonObject.class);
            if (o == null) return null;
            JsonElement e = o.get("error") != null ? o.get("error") : o.get("code");
            return e != null && e.isJsonPrimitive() ? e.getAsString() : null;
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static JsonObject object(String body, String what) {
        try {
            JsonObject o = GSON.fromJson(body, JsonObject.class);
            if (o != null) {
                JsonElement data = o.get("data");
                return data != null && data.isJsonObject() && o.get("nonce") == null && o.get("attestation") == null
                    ? data.getAsJsonObject() : o;
            }
        } catch (RuntimeException e) {
            // falls through to the refusal below
        }
        throw new AuthFIException(what + " did not answer a JSON object", 502, "invalid_response");
    }

    private static String str(JsonElement e) {
        return e != null && e.isJsonPrimitive() ? e.getAsString() : null;
    }
}
