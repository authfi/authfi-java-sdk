package io.authfi.dpop;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import io.authfi.AuthFIException;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** DPoP (RFC 9449) helpers shared by every request an agent sends. */
public final class DPoP {

    /** The {@code DPoP-Nonce} response header. */
    public static final String NONCE_HEADER = "DPoP-Nonce";
    /** The error a server answers when it wants its nonce in the proof. */
    public static final String USE_NONCE = "use_dpop_nonce";

    private static final Map<String, DPoPKey> RUN_KEYS = new ConcurrentHashMap<>();

    private DPoP() {
    }

    /** The {@code htu} of {@code url}: no query, no fragment. */
    public static String htu(String url) {
        int cut = url.length();
        int f = url.indexOf('#');
        if (f >= 0) cut = f;
        int q = url.indexOf('?');
        if (q >= 0 && q < cut) cut = q;
        return url.substring(0, cut);
    }

    /** The scheme, host and port of {@code url}, lower-cased: what a nonce is kept per. */
    public static String origin(String url) {
        URI u = URI.create(url);
        String host = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.ROOT);
        return (u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT)) + "://" + host
            + (u.getPort() >= 0 ? ":" + u.getPort() : "");
    }

    /**
     * The RFC 7638 thumbprint of an EC (P-256) or OKP public JWK.
     *
     * @return the thumbprint, or null for a key shape this SDK does not make
     */
    public static String jwkThumbprint(Map<String, ?> jwk) {
        String kty = String.valueOf(jwk.get("kty"));
        List<String> members = "EC".equals(kty) ? List.of("crv", "kty", "x", "y")
            : "OKP".equals(kty) ? List.of("crv", "kty", "x") : null;
        if (members == null) return null;
        Map<String, String> canonical = new java.util.TreeMap<>();
        for (String m : members) {
            if (!(jwk.get(m) instanceof String v)) return null;
            canonical.put(m, v);
        }
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256")
                .digest(new Gson().toJson(canonical).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String sha256B64(String ascii) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(ascii.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * This process's key for {@code alg}, made on first use. There is one per process and algorithm.
     *
     * @param alg {@code EdDSA} or {@code ES256}
     * @return the run key
     */
    public static DPoPKey runKey(String alg) {
        return RUN_KEYS.computeIfAbsent(alg, DPoPKey::new);
    }

    /**
     * The run key a project accepts: Ed25519 when it lists no algorithms or lists {@code EdDSA}, else
     * P-256 when it lists {@code ES256}, else null (the agent's tokens then stay Bearer).
     *
     * @param advertised the project's {@code dpop_signing_alg_values_supported}
     * @return the key, or null when the project accepts neither algorithm
     */
    public static DPoPKey keyFor(List<String> advertised) {
        if (advertised == null || advertised.isEmpty() || advertised.contains("EdDSA")) return runKey("EdDSA");
        return advertised.contains("ES256") ? runKey("ES256") : null;
    }

    /**
     * The {@code Authorization} and {@code DPoP} headers for {@code token}: a proof of {@code key} when
     * the token is bound, plain Bearer when {@code key} is null.
     *
     * @return the headers to set on the request
     */
    public static Map<String, String> authorizationHeaders(String token, DPoPKey key, String method, String url,
                                                           long nowSeconds, String nonce) {
        Map<String, String> h = new LinkedHashMap<>();
        if (key == null) {
            h.put("Authorization", "Bearer " + token);
        } else {
            h.put("Authorization", "DPoP " + token);
            h.put("DPoP", key.proof(method, url, nowSeconds, token, nonce));
        }
        return h;
    }

    /**
     * The key a minted token is bound to: {@code key} when the answer is a {@code DPoP} token naming its
     * thumbprint in {@code cnf.jkt}, null when the platform left it a Bearer token.
     *
     * @throws AuthFIException {@code dpop_binding_mismatch} when the token is bound to a key this process
     *         does not hold, or to none, since no one here could use it
     */
    public static DPoPKey boundKey(String tokenType, String accessToken, DPoPKey key) {
        if (!"dpop".equalsIgnoreCase(tokenType)) return null;
        String named = null;
        try {
            String[] parts = accessToken.split("\\.");
            JsonObject claims = new Gson().fromJson(new String(
                Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8), JsonObject.class);
            if (claims.has("cnf") && claims.get("cnf").isJsonObject()
                && claims.getAsJsonObject("cnf").has("jkt")) {
                named = claims.getAsJsonObject("cnf").get("jkt").getAsString();
            }
        } catch (RuntimeException e) {
            named = null;
        }
        if (key == null || !key.thumbprint().equals(named)) {
            throw new AuthFIException(
                "the token endpoint bound the token to a key this process does not hold", 200, "dpop_binding_mismatch");
        }
        return key;
    }

    /**
     * True when the server refused for want of its nonce and sent one (RFC 9449 sections 8 and 9).
     *
     * @param status the HTTP status
     * @param nonceHeader the {@code DPoP-Nonce} header value, or null
     * @param wwwAuthenticate the {@code WWW-Authenticate} header value, or null
     * @param body the response body, or null
     * @return whether to send the request once more with the nonce
     */
    public static boolean isNonceChallenge(int status, String nonceHeader, String wwwAuthenticate, String body) {
        if ((status != 400 && status != 401) || nonceHeader == null || nonceHeader.isBlank()) return false;
        if (wwwAuthenticate != null && wwwAuthenticate.toLowerCase(Locale.ROOT).contains(USE_NONCE)) return true;
        try {
            JsonObject o = new Gson().fromJson(body, JsonObject.class);
            return o != null && o.has("error") && USE_NONCE.equals(o.get("error").getAsString());
        } catch (RuntimeException e) {
            return false;
        }
    }
}
