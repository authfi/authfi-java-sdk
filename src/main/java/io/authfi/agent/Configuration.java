package io.authfi.agent;

import io.authfi.AuthFIException;

import java.util.Map;

/**
 * The approved configuration an instance runs: its version and the digest of one profile of it. An
 * instance that names nothing is refused before anything is sent; a new agent that a person is observing
 * asks for {@link #observe()}.
 *
 * @param version the approved version number; 0 only for {@link #observe()}
 * @param digest {@code sha256:<hex>}; empty only for {@link #observe()}
 */
public record Configuration(long version, String digest) {

    /**
     * No version at all: the instance asks to be admitted while a person has an observation window open for
     * the agent. It is never the default. An instance admitted this way cannot ask a person or act for one.
     *
     * @return the observe configuration
     */
    public static Configuration observe() {
        return new Configuration(0, "");
    }

    /** True for {@link #observe()}. */
    public boolean isObserve() {
        return version == 0 && digest.isEmpty();
    }

    /**
     * Whether the environment asks, explicitly, to be admitted with no approved version.
     *
     * @param env the environment
     * @param observe the caller's own request
     * @return true when {@code observe} is set or {@code AUTHFI_CONFIG_OBSERVE} is 1 or true
     * @throws AuthFIException when the variable holds anything but 1, true, 0, false or nothing
     */
    public static boolean observeAsked(Map<String, String> env, boolean observe) {
        if (observe) return true;
        String raw = env.getOrDefault("AUTHFI_CONFIG_OBSERVE", "").trim().toLowerCase(java.util.Locale.ROOT);
        if (raw.isEmpty() || raw.equals("0") || raw.equals("false")) return false;
        if (raw.equals("1") || raw.equals("true")) return true;
        throw new AuthFIException("AUTHFI_CONFIG_OBSERVE is 1 to be observed, or unset; got '" + raw + "'", 400);
    }

    /**
     * The configuration the environment names: {@code AUTHFI_CONFIG_VERSION} with {@code AUTHFI_CONFIG_DIGEST},
     * or {@link #observe()}. Running an approved version and asking to be observed together is refused.
     *
     * @return the configuration, or null when the environment names none
     */
    public static Configuration fromEnv(Map<String, String> env, boolean observe) {
        String version = env.getOrDefault("AUTHFI_CONFIG_VERSION", "").trim();
        String digest = env.getOrDefault("AUTHFI_CONFIG_DIGEST", "").trim();
        if (observeAsked(env, observe)) {
            if (!version.isEmpty() || !digest.isEmpty()) {
                throw new AuthFIException("An instance runs an approved version or asks to be observed, not both: "
                    + "unset AUTHFI_CONFIG_OBSERVE, or unset AUTHFI_CONFIG_VERSION and AUTHFI_CONFIG_DIGEST", 400);
            }
            return observe();
        }
        if (version.isEmpty() && digest.isEmpty()) return null;
        if (!version.matches("[0-9]{1,15}") || !digest.matches("sha256:[0-9a-f]{64}")) {
            throw new AuthFIException("AUTHFI_CONFIG_VERSION is the approved version number and AUTHFI_CONFIG_DIGEST "
                + "is sha256:<64 hex digits>; got '" + version + "' and '" + digest + "'", 400);
        }
        return new Configuration(Long.parseLong(version), digest);
    }
}
