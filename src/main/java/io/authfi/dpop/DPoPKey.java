package io.authfi.dpop;

import com.google.gson.Gson;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.impl.ECDSA;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * A key that signs DPoP proofs (RFC 9449): Ed25519 ({@code EdDSA}), the platform's first choice, or
 * P-256 ({@code ES256}) where the project lists only that.
 *
 * <p>The private half has no accessor, the class is not {@link java.io.Serializable}, and
 * {@link #toString()} leaves the private half out.
 */
public final class DPoPKey {

    private static final Gson GSON = new Gson();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private final PrivateKey privateKey;
    private final Map<String, String> publicJwk;
    private final String alg;
    private final String thumbprint;

    /**
     * Makes a fresh key.
     *
     * @param alg {@code EdDSA} or {@code ES256}
     * @throws IllegalArgumentException for any other algorithm
     */
    public DPoPKey(String alg) {
        if (!"EdDSA".equals(alg) && !"ES256".equals(alg)) {
            throw new IllegalArgumentException("a DPoP key is EdDSA (Ed25519) or ES256 (P-256)");
        }
        this.alg = alg;
        try {
            KeyPair pair;
            Map<String, String> jwk = new TreeMap<>();
            if ("EdDSA".equals(alg)) {
                pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                byte[] spki = pair.getPublic().getEncoded();
                jwk.put("kty", "OKP");
                jwk.put("crv", "Ed25519");
                jwk.put("x", B64.encodeToString(Arrays.copyOfRange(spki, spki.length - 32, spki.length)));
            } else {
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp256r1"));
                pair = g.generateKeyPair();
                ECPublicKey pub = (ECPublicKey) pair.getPublic();
                jwk.put("kty", "EC");
                jwk.put("crv", "P-256");
                jwk.put("x", B64.encodeToString(fixed(pub.getW().getAffineX(), 32)));
                jwk.put("y", B64.encodeToString(fixed(pub.getW().getAffineY(), 32)));
            }
            this.privateKey = pair.getPrivate();
            // A TreeMap orders the members, which is the RFC 7638 canonical form.
            this.thumbprint = B64.encodeToString(MessageDigest.getInstance("SHA-256")
                .digest(GSON.toJson(jwk).getBytes(StandardCharsets.UTF_8)));
            this.publicJwk = Map.copyOf(jwk);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("this runtime cannot make a " + alg + " key", e);
        }
    }

    /** The proof algorithm: {@code EdDSA} or {@code ES256}. */
    public String alg() {
        return alg;
    }

    /** The RFC 7638 thumbprint, which a bound token names in {@code cnf.jkt}. */
    public String thumbprint() {
        return thumbprint;
    }

    /** The public key as a proof header carries it. */
    public Map<String, String> publicJwk() {
        return publicJwk;
    }

    /**
     * A fresh proof for one attempt of {@code method url}: a new {@code jti} and {@code iat}, the URL
     * without query or fragment as {@code htu}, {@code ath} when an access token is given and
     * {@code nonce} when the origin sent one.
     *
     * @param nowSeconds the issue time, epoch seconds
     * @param accessToken the token the proof binds, or null at the token endpoint
     * @param nonce the origin's current {@code DPoP-Nonce}, or null
     * @return the compact proof JWT
     */
    public String proof(String method, String url, long nowSeconds, String accessToken, String nonce) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("htm", method.toUpperCase(Locale.ROOT));
        claims.put("htu", DPoP.htu(url));
        claims.put("iat", nowSeconds);
        if (accessToken != null) claims.put("ath", DPoP.sha256B64(accessToken));
        if (nonce != null) claims.put("nonce", nonce);
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", "dpop+jwt");
        header.put("alg", alg);
        header.put("jwk", publicJwk);
        return sign(header, claims);
    }

    /**
     * A compact JWS of {@code claims} with this key in its own algorithm, typed {@code typ}: the proofs an
     * instance signs for the platform (the platform refuses a proof whose algorithm its key does not imply).
     *
     * @return the compact JWS
     */
    public String signJwt(Map<String, Object> claims, String typ) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("typ", typ);
        header.put("alg", alg);
        return sign(header, claims);
    }

    private String sign(Map<String, Object> header, Map<String, Object> claims) {
        String input = B64.encodeToString(GSON.toJson(header).getBytes(StandardCharsets.UTF_8))
            + "." + B64.encodeToString(GSON.toJson(claims).getBytes(StandardCharsets.UTF_8));
        try {
            Signature s = Signature.getInstance("EdDSA".equals(alg) ? "Ed25519" : "SHA256withECDSA");
            s.initSign(privateKey);
            s.update(input.getBytes(StandardCharsets.UTF_8));
            byte[] sig = s.sign();
            if ("ES256".equals(alg)) sig = ECDSA.transcodeSignatureToConcat(sig, 64);
            return input + "." + B64.encodeToString(sig);
        } catch (GeneralSecurityException | JOSEException e) {
            throw new IllegalStateException("could not sign a DPoP proof", e);
        }
    }

    private static byte[] fixed(BigInteger v, int len) {
        byte[] b = v.toByteArray();
        byte[] out = new byte[len];
        int copy = Math.min(b.length, len);
        System.arraycopy(b, b.length - copy, out, len - copy, copy);
        return out;
    }

    @Override
    public String toString() {
        return "DPoPKey(alg=" + alg + ", thumbprint=" + thumbprint + ")";
    }
}
