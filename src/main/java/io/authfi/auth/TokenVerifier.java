package io.authfi.auth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.authfi.AuthFIConfig;
import io.authfi.AuthFIException;

import java.net.MalformedURLException;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Verifies AuthFI access tokens against the issuer's JWKS.
 *
 * <p>Strict by construction. A token is accepted only when all of these hold:
 * <ul>
 *   <li>it is a compact JWS of three parts, at most 16 KiB, signed with EdDSA, ES256, PS256, RS256,
 *       ML-DSA-44 or ML-DSA-44-Ed25519 by the key its {@code kid} names, and that key suits the
 *       algorithm. By default only the classical four are accepted; the app names the ML-DSA ones
 *       ({@link Builder#algorithms}). ML-DSA-87 is accepted only after
 *       {@link Builder#acceptMlDsa87AgentTokens}. They are checked only against the issuer's separate PQ JWKS, and
 *       the composite accepts only when both of its signatures verify;</li>
 *   <li>its {@code typ} is {@code at+jwt} (RFC 9068), which refuses an ID token, a transaction
 *       token or a security event token offered as a bearer;</li>
 *   <li>{@code iss} equals the configured issuer, {@code aud} contains a configured audience,
 *       {@code exp} is present and in the future, {@code sub} and {@code tenant_id} are present;</li>
 *   <li>it is not sender-constrained ({@code cnf}, {@code authfi_mandate}), because a bearer
 *       presentation of such a token is a replay.</li>
 * </ul>
 * The audience is required: a verifier with no audience would accept a token minted for any other
 * API on the same issuer. Every refusal is an {@link AuthFIException} with status 401 and a
 * {@code token_*} code from the platform's vocabulary.
 */
public class TokenVerifier {

    /** The classical algorithms a verifier accepts until its app names others, see {@link Builder#algorithms}. */
    public static final Set<String> DEFAULT_ALGORITHMS = Set.of("EdDSA", "ES256", "PS256", "RS256");

    /** Every algorithm this SDK can verify; a verifier accepts a subset. */
    public static final Set<String> SUPPORTED_ALGORITHMS =
        Set.of("EdDSA", "ES256", "PS256", "RS256", PqSignature.ML_DSA_44, PqSignature.COMPOSITE);
    private static final int MAX_TOKEN_CHARS = 16 * 1024;
    private static final Duration DEFAULT_LEEWAY = Duration.ofSeconds(60);
    private static final Duration MAX_LEEWAY = Duration.ofSeconds(300);
    private static final Set<String> FIRST_PARTY_AUDIENCES = Set.of("authfi-console", "authfi-workspace");

    private final AuthFIConfig config;
    private final List<String> audiences;
    private final String expectedTenantId;
    private final long leewayMillis;
    private final JWKSource<SecurityContext> keys;
    private final PqKeySource pqKeys;
    private final Set<String> algorithms;
    private final String issuer;

    /** Verifies tokens for the given API audience(s) against the tenant's published keys. */
    public TokenVerifier(AuthFIConfig config, String... audiences) {
        this(builder(config).audience(audiences));
    }

    private TokenVerifier(Builder b) {
        this.config = b.config;
        this.audiences = List.copyOf(b.audiences);
        this.expectedTenantId = b.expectedTenantId;
        this.leewayMillis = b.leeway.toMillis();
        if (audiences.isEmpty()) {
            throw new IllegalArgumentException(
                "A verifier needs the audience(s) of the API it protects. Without one it would accept "
                    + "a token minted for any other API on this issuer.");
        }
        for (String a : audiences) {
            refuseAuthFiAudience(a);
        }
        this.keys = b.keys != null ? b.keys : remoteKeys(b.config);
        this.pqKeys = b.pqKeys != null ? b.pqKeys : remotePqKeys(b.pqJwksUrl != null ? b.pqJwksUrl : b.config.pqJwksUrl(), b.acceptMlDsa87);
        Set<String> allowed = new TreeSet<>(b.algorithms);
        if (b.acceptMlDsa87) {
            allowed.add(PqSignature.ML_DSA_87);
        }
        this.algorithms = Set.copyOf(allowed);
        this.issuer = b.issuer != null ? b.issuer : b.config.issuer();
    }

    public static Builder builder(AuthFIConfig config) {
        return new Builder(config);
    }

    /** Configures a {@link TokenVerifier}. */
    public static final class Builder {
        private final AuthFIConfig config;
        private final List<String> audiences = new ArrayList<>();
        private String expectedTenantId;
        private Duration leeway = DEFAULT_LEEWAY;
        private JWKSource<SecurityContext> keys;
        private PqKeySource pqKeys;
        private Set<String> algorithms = DEFAULT_ALGORITHMS;
        private boolean acceptMlDsa87;
        private String pqJwksUrl;
        private String issuer;

        private Builder(AuthFIConfig config) {
            this.config = config;
        }

        /** The audience(s) of the API being protected; a token must name one of them. */
        public Builder audience(String... values) {
            for (String v : values) {
                if (v != null && !v.isBlank()) audiences.add(v);
            }
            return this;
        }

        /** Pins the {@code tenant_id} claim. Set it when this server trusts more than one issuer. */
        public Builder expectedTenantId(String tenantId) {
            this.expectedTenantId = tenantId;
            return this;
        }

        /** Clock skew allowed on exp, nbf and iat, 0 to 5 minutes. Default 60 seconds. */
        public Builder leeway(Duration value) {
            if (value.isNegative() || value.compareTo(MAX_LEEWAY) > 0) {
                throw new IllegalArgumentException("leeway must be between 0 and 5 minutes");
            }
            this.leeway = value;
            return this;
        }

        /**
         * Pins the algorithms this verifier accepts to exactly the ones named: the token never chooses. Default
         * (not called): the classical {@link #DEFAULT_ALGORITHMS}, so a post-quantum token is refused until the
         * app names {@code ML-DSA-44} or {@code ML-DSA-44-Ed25519}, and classical passes only if also named. A
         * token whose {@code alg} is not named is refused before any key is fetched.
         *
         * @throws IllegalArgumentException when a name is not in {@link #SUPPORTED_ALGORITHMS} or none is given
         */
        public Builder algorithms(String... names) {
            Set<String> chosen = new TreeSet<>(List.of(names));
            if (chosen.isEmpty() || !SUPPORTED_ALGORITHMS.containsAll(chosen)) {
                throw new IllegalArgumentException("algorithms must be a non-empty subset of " + new TreeSet<>(SUPPORTED_ALGORITHMS));
            }
            this.algorithms = Set.copyOf(chosen);
            return this;
        }

        /**
         * Opts in to ML-DSA-87 agent access tokens (FIPS 204, signature 4,627 bytes). Default false: ML-DSA-87
         * is on no allow-list and its keys are not read from the PQ JWKS, so behaviour is unchanged. When true,
         * {@code ML-DSA-87} is added to the accepted algorithms (whatever {@link #algorithms} names) and a token
         * with that {@code alg} is verified only by a PQ JWKS key whose own {@code alg} is {@code ML-DSA-87}.
         */
        public Builder acceptMlDsa87AgentTokens(boolean accept) {
            this.acceptMlDsa87 = accept;
            return this;
        }

        /** Verifies against the given PQ keys instead of the tenant's PQ JWKS endpoint. */
        Builder pqKeys(PqKeySource source) {
            this.pqKeys = source;
            return this;
        }

        /** Fetches the PQ JWKS from this URL instead of the tenant's; for tests against a local server. */
        Builder pqJwksUrl(String value) {
            this.pqJwksUrl = value;
            return this;
        }

        /** Expects this issuer instead of the one the configuration derives; for tests against shared vectors. */
        Builder issuer(String value) {
            this.issuer = value;
            return this;
        }

        /** Verifies against the given keys instead of the tenant's JWKS endpoint. */
        Builder keys(JWKSource<SecurityContext> source) {
            this.keys = source;
            return this;
        }

        public TokenVerifier build() {
            return new TokenVerifier(this);
        }
    }

    private void refuseAuthFiAudience(String audience) {
        String issuer = config.issuer();
        String base = config.baseUrl();
        boolean own = audience.equals(issuer) || audience.startsWith(issuer + "/")
            || (base != null && (audience.equals(base) || audience.startsWith(base + "/")))
            || FIRST_PARTY_AUDIENCES.contains(audience);
        if (own) {
            throw new IllegalArgumentException(
                "The audience '" + audience + "' is AuthFI's own. Tokens minted for the gateway carry it, so "
                    + "accepting it would let them be replayed at your API. Mint the token with "
                    + "resource=<your API's client id> and verify that audience.");
        }
    }

    private static JWKSource<SecurityContext> remoteKeys(AuthFIConfig config) {
        try {
            return JWKSourceBuilder
                .create(URI.create(config.jwksUrl()).toURL(), new DefaultResourceRetriever(3000, 3000, 64 * 1024))
                .retrying(true)
                .outageTolerant(true)
                .build();
        } catch (MalformedURLException | IllegalArgumentException e) {
            throw new AuthFIException("Invalid JWKS URL: " + config.jwksUrl(), e);
        }
    }

    private static PqKeySource remotePqKeys(String url, boolean acceptMlDsa87) {
        try {
            return new RemotePqKeySource(URI.create(url).toURL(), acceptMlDsa87);
        } catch (MalformedURLException | IllegalArgumentException e) {
            throw new AuthFIException("Invalid PQ JWKS URL: " + url, e);
        }
    }

    private static AuthFIException refuse(String code) {
        return new AuthFIException("Token verification failed: " + code, 401, code);
    }

    /** Verify a JWT string and return parsed claims. */
    public AuthFIClaims verify(String token) {
        if (token == null || token.isBlank()) {
            throw refuse("token_missing");
        }
        if (token.length() > MAX_TOKEN_CHARS || token.chars().filter(c -> c == '.').count() != 2) {
            throw refuse("token_malformed");
        }
        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(token);
        } catch (ParseException e) {
            throw refuse("token_malformed");
        }
        JWSHeader header = jwt.getHeader();

        String typ = header.getType() == null ? null : header.getType().getType();
        if (typ == null || !(typ.equalsIgnoreCase("at+jwt") || typ.equalsIgnoreCase("application/at+jwt"))) {
            throw refuse("token_not_access_token");
        }
        if (!algorithms.contains(header.getAlgorithm().getName())) {
            throw refuse("token_signature_invalid");
        }
        if (header.getCriticalParams() != null && !header.getCriticalParams().isEmpty()) {
            throw refuse("token_claims_invalid");
        }
        if (header.getKeyID() == null || header.getKeyID().isBlank()) {
            throw refuse("token_key_unknown");
        }

        if (PqSignature.isPq(header.getAlgorithm().getName())) {
            verifyPqSignature(jwt, header);
        } else {
            verifySignature(jwt, header);
        }

        JWTClaimsSet claims;
        try {
            claims = jwt.getJWTClaimsSet();
        } catch (ParseException e) {
            throw refuse("token_malformed");
        }
        checkClaims(claims);
        return AuthFIClaims.from(claims);
    }

    private void verifySignature(SignedJWT jwt, JWSHeader header) {
        List<JWK> candidates;
        try {
            candidates = keys.get(new JWKSelector(new JWKMatcher.Builder().keyID(header.getKeyID()).build()), null);
        } catch (RateLimitReachedException e) {
            // An unknown kid already caused a refetch moments ago; to the caller it is still an unknown key.
            throw refuse("token_key_unknown");
        } catch (Exception e) {
            throw new AuthFIException("The signing keys could not be fetched", 503, "token_key_unknown");
        }
        JWSAlgorithm alg = header.getAlgorithm();
        boolean sawKey = false;
        // Only signing keys, and every key that carries the kid: a rotation can briefly publish two.
        for (JWK key : candidates == null ? List.<JWK>of() : candidates) {
            if (key.getKeyUse() != null && !KeyUse.SIGNATURE.equals(key.getKeyUse())) continue;
            sawKey = true;
            // A key that declares an algorithm signs with that one only; the token's header never overrides it.
            if (key.getAlgorithm() != null && !key.getAlgorithm().getName().equals(alg.getName())) continue;
            try {
                boolean ok = alg.equals(JWSAlgorithm.EdDSA) && key instanceof OctetKeyPair okp
                    ? verifyEd25519(jwt, okp)
                    : jwt.verify(verifierFor(alg, key));
                if (ok) return;
            } catch (JOSEException | GeneralSecurityException e) {
                // This key's type does not suit the algorithm, or the key is unusable; try the next.
            }
        }
        throw refuse(sawKey ? "token_signature_invalid" : "token_key_unknown");
    }

    /**
     * Checks a ML-DSA-44, ML-DSA-87 (opt-in) or composite signature against the PQ JWKS only. The key must carry the same
     * {@code alg} as the header, so a pure token never verifies under a composite key or the reverse, and a
     * kid that exists only in the classical JWKS is an unknown key: there is no fallback to a classical
     * algorithm. A PQ JWKS that cannot be fetched is a refusal (503), never a pass.
     */
    private void verifyPqSignature(SignedJWT jwt, JWSHeader header) {
        String alg = header.getAlgorithm().getName();
        List<PqKey> candidates;
        try {
            candidates = pqKeys.keysFor(header.getKeyID());
        } catch (Exception e) {
            throw new AuthFIException("The post-quantum signing keys could not be fetched", 503, "token_key_unknown");
        }
        if (candidates.isEmpty()) {
            throw refuse("token_key_unknown");
        }
        byte[] input = jwt.getSigningInput();
        byte[] signature = jwt.getSignature().decode();
        boolean sawKey = false;
        for (PqKey key : candidates) {
            if (!key.alg().equals(alg)) continue;
            sawKey = true;
            if (PqSignature.verify(alg, key.pub(), input, signature)) return;
        }
        throw refuse(sawKey ? "token_signature_invalid" : "token_key_unknown");
    }

    /** SPKI prefix of an Ed25519 public key; the 32-byte key follows. */
    private static final byte[] ED25519_SPKI = {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    /**
     * Ed25519 is checked with the JDK's own provider (Java 15 and later), so the SDK needs no extra
     * crypto library on the path that decides whether a token is genuine.
     */
    private static boolean verifyEd25519(SignedJWT jwt, OctetKeyPair okp) throws GeneralSecurityException {
        if (!Curve.Ed25519.equals(okp.getCurve())) {
            return false;
        }
        byte[] x = okp.getDecodedX();
        if (x.length != 32) {
            return false;
        }
        byte[] spki = new byte[ED25519_SPKI.length + 32];
        System.arraycopy(ED25519_SPKI, 0, spki, 0, ED25519_SPKI.length);
        System.arraycopy(x, 0, spki, ED25519_SPKI.length, 32);
        Signature sig = Signature.getInstance("Ed25519");
        sig.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki)));
        sig.update(jwt.getSigningInput());
        return sig.verify(jwt.getSignature().decode());
    }

    private static JWSVerifier verifierFor(JWSAlgorithm alg, JWK key) throws JOSEException {
        if (alg.equals(JWSAlgorithm.ES256) && key instanceof ECKey ec) {
            return new ECDSAVerifier(ec.toPublicJWK());
        }
        if ((alg.equals(JWSAlgorithm.RS256) || alg.equals(JWSAlgorithm.PS256)) && key instanceof RSAKey rsa) {
            return new RSASSAVerifier(rsa.toPublicJWK());
        }
        throw new JOSEException("key type does not suit " + alg.getName());
    }

    private void checkClaims(JWTClaimsSet c) {
        if (!issuer.equals(c.getIssuer())) {
            throw refuse("token_issuer_not_accepted");
        }
        Date exp = c.getExpirationTime();
        if (exp == null) {
            throw refuse("token_claims_invalid");
        }
        long now = System.currentTimeMillis();
        if (exp.getTime() + leewayMillis < now) {
            throw refuse("token_expired");
        }
        if (c.getNotBeforeTime() != null && c.getNotBeforeTime().getTime() - leewayMillis > now) {
            throw refuse("token_claims_invalid");
        }
        if (c.getIssueTime() != null && c.getIssueTime().getTime() - leewayMillis > now) {
            throw refuse("token_claims_invalid");
        }
        if (c.getSubject() == null || c.getSubject().isBlank()) {
            throw refuse("token_claims_invalid");
        }
        List<String> aud = c.getAudience();
        if (aud == null || aud.stream().noneMatch(audiences::contains)) {
            throw refuse("token_audience_mismatch");
        }
        Object tenant = c.getClaim("tenant_id");
        if (!(tenant instanceof String t) || t.isBlank()) {
            throw refuse("token_no_tenant");
        }
        if (expectedTenantId != null && !expectedTenantId.equals(t)) {
            throw refuse("token_tenant_not_issuers");
        }
        if (c.getClaim("cnf") != null || c.getClaim("authfi_mandate") != null) {
            throw refuse("token_dpop_proof_required");
        }
        if (c.getClaim("act") instanceof Map<?, ?> act && act.containsKey("act")) {
            throw refuse("token_act_chain_unsupported");
        }
    }

    /** Verify from Authorization header value (Bearer xxx). */
    public AuthFIClaims verifyHeader(String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            throw refuse("token_missing");
        }
        return verify(authorizationHeader.substring(7).trim());
    }

    /** Check that claims have ALL required permissions. */
    public void requirePermissions(AuthFIClaims claims, String... permissions) {
        for (String p : permissions) {
            if (!claims.permissions().contains(p)) {
                throw new AuthFIException("Missing permission: " + p, 403, "insufficient_permissions");
            }
        }
    }

    /** Check that claims have ANY of the required roles. */
    public void requireRole(AuthFIClaims claims, String... roles) {
        for (String r : roles) {
            if (claims.roles().contains(r)) return;
        }
        throw new AuthFIException("Insufficient role", 403, "insufficient_role");
    }

    /** Check that claims belong to a specific organization. */
    public void requireOrg(AuthFIClaims claims, String orgSlug) {
        if (!orgSlug.equals(claims.orgSlug())) {
            throw new AuthFIException("Not a member of organization: " + orgSlug, 403);
        }
    }
}
