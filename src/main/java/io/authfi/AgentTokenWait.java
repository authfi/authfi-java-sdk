package io.authfi;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.DoubleSupplier;
import java.util.function.LongSupplier;

/**
 * How long an agent waits before it asks for a token again after a failure: 5 s, doubling with jitter, to 5 minutes
 * after a refusal and 30 s after a platform that could not answer. Until then the failure is thrown again and no
 * request is sent.
 *
 * <p>The wait belongs to the agent: every {@link AuthFI} this process makes for the same agent and credential shares
 * it. When it ends one caller asks, and the others hold until its answer.
 */
final class AgentTokenWait {

    private static final long BASE_MS = 5_000;
    private static final long REFUSED_MAX_MS = 300_000;
    private static final long UNAVAILABLE_MAX_MS = 30_000;
    private static final int MAX_AGENTS = 1024;

    private static final Map<String, AgentTokenWait> WAITS = new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, AgentTokenWait> eldest) {
            return size() > MAX_AGENTS;
        }
    };

    private static final byte[] PROCESS_SALT = new byte[32];

    static {
        new SecureRandom().nextBytes(PROCESS_SALT);
    }

    private final LongSupplier millis;
    private final DoubleSupplier random;
    private int failures;
    private long until;
    private AuthFIException error;
    /** Moves with every wait given and every attempt let through after a failure. */
    private long round;

    AgentTokenWait(LongSupplier millis, DoubleSupplier random) {
        this.millis = millis;
        this.random = random;
    }

    /** This process's wait for the agent {@code agentId} that asks at {@code endpoint} with {@code credential}. */
    static AgentTokenWait of(String endpoint, String agentId, String credential) {
        String who = nameOf(endpoint, agentId, credential);
        synchronized (WAITS) {
            return WAITS.computeIfAbsent(who, k ->
                new AgentTokenWait(() -> System.nanoTime() / 1_000_000L, () -> ThreadLocalRandom.current().nextDouble()));
        }
    }

    /** SHA-256 over this process's salt and each part with its length: it names the parts and shows none of them. */
    private static String nameOf(String... parts) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(PROCESS_SALT);
            for (String part : parts) {
                byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
                digest.update((bytes.length + ":").getBytes(StandardCharsets.UTF_8));
                digest.update(bytes);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java platform has SHA-256", e);
        }
    }

    /**
     * Throws the held failure while the wait lasts; returns the attempt's ticket when a request may be sent. The caller
     * gives the ticket to {@link #failed}, and to {@link #release} when the attempt is over.
     */
    synchronized long check() {
        if (error == null) return 0;
        long now = millis.getAsLong();
        if (now >= until) {
            until = now + UNAVAILABLE_MAX_MS;
            return ++round;
        }
        var held = new AuthFIException(error.getMessage() + " [held: no request was sent; the next attempt is allowed in "
            + (until - now + 999) / 1000 + "s]", error.getStatus(), error.getCode());
        held.initCause(error);
        throw held;
    }

    /** Starts or extends the wait after a request failed. {@code retryAfterSeconds} is 0 when the answer named none. */
    synchronized void failed(AuthFIException failure, boolean refused, long retryAfterSeconds, long ticket) {
        long now = millis.getAsLong();
        boolean asked = ticket != 0 && ticket == round;
        if (error != null && !asked && now < until) {
            return; // sent before another caller's failure, which already started the wait
        }
        failures++;
        long cap = refused ? REFUSED_MAX_MS : UNAVAILABLE_MAX_MS;
        long ceiling = Math.min(cap, BASE_MS << Math.min(failures - 1, 20));
        long wait = (long) (ceiling * (0.5 + 0.5 * random.getAsDouble()));
        until = now + Math.max(wait, Math.min(retryAfterSeconds, REFUSED_MAX_MS / 1000) * 1000);
        error = failure;
        round++;
    }

    /** Lets another caller ask at once when the attempt of {@code ticket} ended with no answer to record. */
    synchronized void release(long ticket) {
        if (ticket != 0 && ticket == round) until = millis.getAsLong();
    }

    /** Forgets every failure. */
    synchronized void succeeded() {
        failures = 0;
        until = 0;
        error = null;
    }
}
