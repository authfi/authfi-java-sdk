package io.authfi.auth;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.signers.MLDSASigner;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * Verifies the post-quantum JWS algorithms AuthFI issues: pure ML-DSA-44 and ML-DSA-87 (FIPS 204, empty
 * context) and the composite ML-DSA-44 plus Ed25519.
 *
 * <p>The composite checks both halves over the same message representative and accepts only when both
 * pass; a signature of any other length is refused. Every failure is {@code false}, never an exception.
 */
final class PqSignature {

    static final String ML_DSA_44 = "ML-DSA-44";
    static final String COMPOSITE = "ML-DSA-44-Ed25519";
    static final String ML_DSA_87 = "ML-DSA-87";

    static final int ML_DSA_PUBLIC_KEY = 1312;
    static final int ML_DSA_SIGNATURE = 2420;
    static final int ML_DSA_87_PUBLIC_KEY = 2592;
    static final int ML_DSA_87_SIGNATURE = 4627;
    static final int ED25519_PUBLIC_KEY = 32;
    static final int ED25519_SIGNATURE = 64;

    private static final byte[] LABEL = "COMPSIG-MLDSA44-Ed25519-SHA512".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PREFIX = "CompositeAlgorithmSignatures2025".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ED25519_SPKI = {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    private PqSignature() {
    }

    /** True when {@code alg} is a post-quantum algorithm this SDK verifies. */
    static boolean isPq(String alg) {
        return ML_DSA_44.equals(alg) || COMPOSITE.equals(alg) || ML_DSA_87.equals(alg);
    }

    /** The public key length a key of this algorithm must have, or -1 for an unknown algorithm. */
    static int publicKeySize(String alg) {
        return switch (alg) {
            case ML_DSA_44 -> ML_DSA_PUBLIC_KEY;
            case COMPOSITE -> ML_DSA_PUBLIC_KEY + ED25519_PUBLIC_KEY;
            case ML_DSA_87 -> ML_DSA_87_PUBLIC_KEY;
            default -> -1;
        };
    }

    /**
     * Verifies {@code signature} over {@code message} with {@code pub}.
     *
     * @param alg one of {@link #ML_DSA_44}, {@link #COMPOSITE} and {@link #ML_DSA_87}
     * @param pub the raw public key, exactly {@link #publicKeySize(String)} bytes
     * @param message the JWS signing input
     * @param signature the decoded JWS signature
     * @return true only when every required half verifies
     */
    static boolean verify(String alg, byte[] pub, byte[] message, byte[] signature) {
        return verify(alg, pub, message, signature, new byte[0]);
    }

    /**
     * Verifies with an application context of at most 255 bytes; a JWS always uses the empty context.
     *
     * @param context the FIPS 204 context string
     * @return true only when every required half verifies
     */
    static boolean verify(String alg, byte[] pub, byte[] message, byte[] signature, byte[] context) {
        try {
            if (context == null || context.length > 255) {
                return false;
            }
            if (pub == null || signature == null || pub.length != publicKeySize(alg)) {
                return false;
            }
            if (ML_DSA_44.equals(alg)) {
                return signature.length == ML_DSA_SIGNATURE && mlDsa(pub, message, context, signature);
            }
            if (ML_DSA_87.equals(alg)) {
                return signature.length == ML_DSA_87_SIGNATURE
                    && mlDsa(MLDSAParameters.ml_dsa_87, pub, message, context, signature);
            }
            if (signature.length != ML_DSA_SIGNATURE + ED25519_SIGNATURE) {
                return false;
            }
            byte[] mp = representative(message, context);
            byte[] pq = Arrays.copyOfRange(signature, 0, ML_DSA_SIGNATURE);
            byte[] ed = Arrays.copyOfRange(signature, ML_DSA_SIGNATURE, signature.length);
            boolean pqOk = mlDsa(Arrays.copyOfRange(pub, 0, ML_DSA_PUBLIC_KEY), mp, LABEL, pq);
            boolean edOk = ed25519(Arrays.copyOfRange(pub, ML_DSA_PUBLIC_KEY, pub.length), mp, ed);
            return pqOk && edOk;
        } catch (RuntimeException | GeneralSecurityException e) {
            return false;
        }
    }

    private static byte[] representative(byte[] message, byte[] context) throws GeneralSecurityException {
        byte[] digest = MessageDigest.getInstance("SHA-512").digest(message);
        byte[] out = new byte[PREFIX.length + LABEL.length + 1 + context.length + digest.length];
        int at = 0;
        System.arraycopy(PREFIX, 0, out, at, PREFIX.length);
        at += PREFIX.length;
        System.arraycopy(LABEL, 0, out, at, LABEL.length);
        at += LABEL.length;
        out[at++] = (byte) context.length;
        System.arraycopy(context, 0, out, at, context.length);
        at += context.length;
        System.arraycopy(digest, 0, out, at, digest.length);
        return out;
    }

    static boolean mlDsa(byte[] pub, byte[] message, byte[] context, byte[] signature) {
        return mlDsa(MLDSAParameters.ml_dsa_44, pub, message, context, signature);
    }

    private static boolean mlDsa(MLDSAParameters params, byte[] pub, byte[] message, byte[] context, byte[] signature) {
        MLDSAPublicKeyParameters key = new MLDSAPublicKeyParameters(params, pub);
        MLDSASigner signer = new MLDSASigner();
        signer.init(false, new ParametersWithContext(key, context));
        signer.update(message, 0, message.length);
        return signer.verifySignature(signature);
    }

    private static boolean ed25519(byte[] pub, byte[] message, byte[] signature) throws GeneralSecurityException {
        byte[] spki = new byte[ED25519_SPKI.length + pub.length];
        System.arraycopy(ED25519_SPKI, 0, spki, 0, ED25519_SPKI.length);
        System.arraycopy(pub, 0, spki, ED25519_SPKI.length, pub.length);
        Signature sig = Signature.getInstance("Ed25519");
        sig.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki)));
        sig.update(message);
        return sig.verify(signature);
    }
}
