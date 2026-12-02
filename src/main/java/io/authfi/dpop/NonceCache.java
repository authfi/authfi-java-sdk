package io.authfi.dpop;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** The latest {@code DPoP-Nonce} each origin answered. */
public final class NonceCache {

    private final Map<String, String> nonces = new ConcurrentHashMap<>();

    /** The nonce to send to {@code url}'s origin, or null. */
    public String get(String url) {
        return nonces.get(DPoP.origin(url));
    }

    /** Keeps the nonce {@code url}'s origin answered; a blank nonce is ignored. */
    public void remember(String url, String nonce) {
        if (nonce != null && !nonce.isBlank()) nonces.put(DPoP.origin(url), nonce);
    }
}
