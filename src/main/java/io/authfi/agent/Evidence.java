package io.authfi.agent;

import io.authfi.AuthFIException;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * Where an agent instance runs, and the file that proves it: on Kubernetes the projected service-account
 * token.
 *
 * @param kind {@code k8s}
 * @param path the file holding the evidence
 */
public record Evidence(String kind, String path) {

    /** Where the kubelet projects the service-account token by default. */
    public static final String K8S_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token";

    /**
     * The evidence this process can show: the file named by {@code AUTHFI_SERVICE_ACCOUNT_TOKEN_FILE}, else
     * the default projected token when it exists.
     *
     * @param env the environment
     * @return the evidence, or null when the process shows none
     * @throws AuthFIException when a device key is named, which this SDK cannot use yet
     */
    public static Evidence find(Map<String, String> env) {
        String device = env.getOrDefault("AUTHFI_DEVICE_KEY_FILE", "").trim();
        if (!device.isEmpty()) {
            throw new AuthFIException("AUTHFI_DEVICE_KEY_FILE is set, but this SDK signs an instance in with "
                + "Kubernetes evidence only. Run the agent on its bound pod, or use another SDK for a device.",
                501, "device_evidence_unsupported");
        }
        String named = env.getOrDefault("AUTHFI_SERVICE_ACCOUNT_TOKEN_FILE", "").trim();
        if (!named.isEmpty()) return new Evidence("k8s", named);
        return Files.isRegularFile(Path.of(K8S_TOKEN_PATH)) ? new Evidence("k8s", K8S_TOKEN_PATH) : null;
    }
}
