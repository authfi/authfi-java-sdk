package io.authfi.auth;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jose.util.Resource;

import java.io.IOException;
import java.net.URL;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * Fetches and caches the issuer's PQ JWKS ({@code /.well-known/jwks-pq.json}).
 *
 * <p>Only {@code AKP} keys of an algorithm this SDK verifies (ML-DSA-87 only when the app opted in), with a public key of exactly the right length
 * and no private member, are kept; anything else is dropped. A kid that is not cached triggers one refetch
 * per {@link #REFETCH_INTERVAL}. A failed fetch serves the cached set for up to {@link #STALE_LIMIT} and
 * after that fails closed.
 */
final class RemotePqKeySource implements PqKeySource {

    static final Duration TTL = Duration.ofMinutes(5);
    static final Duration REFETCH_INTERVAL = Duration.ofSeconds(30);
    static final Duration STALE_LIMIT = Duration.ofHours(1);
    private static final Set<String> PRIVATE_MEMBERS = Set.of("priv", "d", "p", "q", "dp", "dq", "qi", "k", "seed");

    /** Reads the key set document; a seam so tests need no network. */
    interface Fetcher {
        String fetch() throws IOException;
    }

    private final Fetcher fetcher;
    private final LongSupplier clock;
    private final boolean acceptMlDsa87;
    private List<PqKey> keys = List.of();
    private long fetchedAt = Long.MIN_VALUE;
    private long attemptedAt = Long.MIN_VALUE;

    RemotePqKeySource(URL url) {
        this(url, false);
    }

    RemotePqKeySource(URL url, boolean acceptMlDsa87) {
        this(() -> {
            Resource r = new DefaultResourceRetriever(3000, 3000, 64 * 1024).retrieveResource(url);
            return r.getContent();
        }, System::currentTimeMillis, acceptMlDsa87);
    }

    RemotePqKeySource(Fetcher fetcher, LongSupplier clockMillis) {
        this(fetcher, clockMillis, false);
    }

    RemotePqKeySource(Fetcher fetcher, LongSupplier clockMillis, boolean acceptMlDsa87) {
        this.fetcher = fetcher;
        this.clock = clockMillis;
        this.acceptMlDsa87 = acceptMlDsa87;
    }

    @Override
    public synchronized List<PqKey> keysFor(String kid) throws IOException {
        long now = clock.getAsLong();
        if (fetchedAt != Long.MIN_VALUE && now - fetchedAt > STALE_LIMIT.toMillis()) {
            keys = List.of();
            fetchedAt = Long.MIN_VALUE;
        }
        boolean have = fetchedAt != Long.MIN_VALUE;
        boolean fresh = have && now - fetchedAt < TTL.toMillis();
        boolean known = have && keys.stream().anyMatch(k -> k.kid().equals(kid));
        boolean mayProbe = attemptedAt == Long.MIN_VALUE || now - attemptedAt >= REFETCH_INTERVAL.toMillis();
        if (!have) {
            if (!mayProbe) throw new IOException("PQ JWKS fetch failed moments ago");
            refresh(now, false);
        } else if (mayProbe && (!fresh || !known)) {
            refresh(now, true);
        }
        return keys.stream().filter(k -> k.kid().equals(kid)).toList();
    }

    private void refresh(long now, boolean have) throws IOException {
        attemptedAt = now;
        try {
            keys = parse(fetcher.fetch(), acceptMlDsa87);
            fetchedAt = now;
        } catch (IOException | RuntimeException e) {
            if (!have) {
                throw e instanceof IOException io ? io : new IOException("PQ JWKS unreadable", e);
            }
        }
    }

    /** Parses a JWKS document into the keys this SDK can use by default (no ML-DSA-87). */
    static List<PqKey> parse(String json) throws IOException {
        return parse(json, false);
    }

    /**
     * Parses a JWKS document into the keys this SDK can use; an ML-DSA-87 key is kept only when
     * {@code acceptMlDsa87} is true.
     */
    static List<PqKey> parse(String json, boolean acceptMlDsa87) throws IOException {
        JsonObject root;
        try {
            root = JsonParser.parseString(json).getAsJsonObject();
        } catch (RuntimeException e) {
            throw new IOException("PQ JWKS is not a JSON object", e);
        }
        if (!root.has("keys") || !root.get("keys").isJsonArray()) {
            throw new IOException("PQ JWKS has no keys array");
        }
        List<PqKey> out = new ArrayList<>();
        for (JsonElement el : root.getAsJsonArray("keys")) {
            PqKey key = parseKey(el, acceptMlDsa87);
            if (key != null) out.add(key);
        }
        return List.copyOf(out);
    }

    private static PqKey parseKey(JsonElement el, boolean acceptMlDsa87) {
        if (!el.isJsonObject()) return null;
        JsonObject k = el.getAsJsonObject();
        for (String m : PRIVATE_MEMBERS) {
            if (k.has(m)) return null;
        }
        String kty = str(k, "kty");
        String alg = str(k, "alg");
        String kid = str(k, "kid");
        String use = str(k, "use");
        String pub = str(k, "pub");
        if (PqSignature.ML_DSA_87.equals(alg) && !acceptMlDsa87) {
            return null;
        }
        if (!"AKP".equals(kty) || alg == null || !PqSignature.isPq(alg) || kid == null || kid.isBlank()
            || pub == null || (use != null && !"sig".equals(use))) {
            return null;
        }
        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(pub);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return raw.length == PqSignature.publicKeySize(alg) ? new PqKey(kid, alg, raw) : null;
    }

    private static String str(JsonObject o, String name) {
        JsonElement e = o.get(name);
        return e != null && e.isJsonPrimitive() && e.getAsJsonPrimitive().isString() ? e.getAsString() : null;
    }
}
