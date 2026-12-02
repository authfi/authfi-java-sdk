package io.authfi.agent;

import io.authfi.AuthFIException;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * What an agent instance needs to sign in by attestation: where it runs, the configuration it runs, and
 * optionally the digest of its image.
 *
 * @param evidence where the instance runs
 * @param config the approved configuration it names (or {@link Configuration#observe()})
 * @param imageDigest {@code sha256:<64 hex>}, or null
 */
public record InstanceSettings(Evidence evidence, Configuration config, String imageDigest) {

    private static final Pattern IMAGE = Pattern.compile("sha256:[0-9a-f]{64}");

    /**
     * Validates the settings.
     *
     * @throws AuthFIException when the evidence or the configuration is missing, or the image digest is malformed
     */
    public InstanceSettings {
        if (evidence == null) {
            throw new AuthFIException("An instance needs evidence of where it runs: a projected service-account "
                + "token (AUTHFI_SERVICE_ACCOUNT_TOKEN_FILE, or the default path on Kubernetes).", 400);
        }
        if (config == null) {
            throw new AuthFIException("An instance runs one approved configuration: set AUTHFI_CONFIG_VERSION and "
                + "AUTHFI_CONFIG_DIGEST (sha256:<hex>). The platform attests no instance without one. A new agent "
                + "that a person is observing asks for that with AUTHFI_CONFIG_OBSERVE=1.", 400);
        }
        if (imageDigest != null && !IMAGE.matcher(imageDigest).matches()) {
            throw new AuthFIException(
                "AUTHFI_IMAGE_DIGEST is sha256: and 64 lowercase hex digits; got '" + imageDigest + "'", 400);
        }
    }

    /**
     * The instance the environment names, or null when it names a key-held agent. The environment shows an
     * instance when it has evidence and either names a configuration, asks to be observed, or names no agent
     * key (every pod has a service-account token, so evidence alone does not say the agent was set up to
     * sign in by attestation).
     *
     * @param env the environment
     * @param observe the caller's own request to be observed
     * @return the settings, or null
     * @throws AuthFIException when observe is asked and the environment shows no instance
     */
    public static InstanceSettings fromEnv(Map<String, String> env, boolean observe) {
        Evidence evidence = Evidence.find(env);
        boolean namesKey = !env.getOrDefault("AUTHFI_AGENT_PRIVATE_KEY", "").isBlank()
            || !env.getOrDefault("AUTHFI_AGENT_SECRET", "").isBlank()
            || !env.getOrDefault("AUTHFI_AGENT_PRIVATE_KEY_FILE", "").isBlank();
        boolean namesConfig = !env.getOrDefault("AUTHFI_CONFIG_VERSION", "").isBlank()
            || !env.getOrDefault("AUTHFI_CONFIG_DIGEST", "").isBlank();
        boolean asked = Configuration.observeAsked(env, observe);
        if (evidence == null || !(namesConfig || asked || !namesKey)) {
            if (asked) {
                throw new AuthFIException("observe is for an agent that signs in as an instance (a projected "
                    + "service-account token); this environment does not show one", 400);
            }
            return null;
        }
        String image = env.getOrDefault("AUTHFI_IMAGE_DIGEST", "").trim();
        return new InstanceSettings(evidence, Configuration.fromEnv(env, observe), image.isEmpty() ? null : image);
    }
}
