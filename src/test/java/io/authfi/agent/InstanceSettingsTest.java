package io.authfi.agent;

import io.authfi.AuthFIException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class InstanceSettingsTest {

    private static final String DIGEST = "sha256:" + "a".repeat(64);

    @TempDir
    Path dir;

    private Map<String, String> env(String... kv) throws Exception {
        Path token = dir.resolve("token");
        Files.writeString(token, "e30.e30.s");
        Map<String, String> m = new HashMap<>();
        m.put("AUTHFI_SERVICE_ACCOUNT_TOKEN_FILE", token.toString());
        for (int i = 0; i < kv.length; i += 2) m.put(kv[i], kv[i + 1]);
        return m;
    }

    @Test
    void anApprovedVersionOnAPodIsAnInstance() throws Exception {
        InstanceSettings s = InstanceSettings.fromEnv(
            env("AUTHFI_CONFIG_VERSION", "3", "AUTHFI_CONFIG_DIGEST", DIGEST, "AUTHFI_IMAGE_DIGEST", DIGEST), false);
        assertEquals("k8s", s.evidence().kind());
        assertEquals(new Configuration(3, DIGEST), s.config());
        assertEquals(DIGEST, s.imageDigest());
        assertFalse(s.config().isObserve());
    }

    @Test
    void aKeyWithNoConfigurationStaysAKeyHeldAgent() throws Exception {
        assertNull(InstanceSettings.fromEnv(env("AUTHFI_AGENT_PRIVATE_KEY_FILE", "/k"), false));
        assertNull(InstanceSettings.fromEnv(env("AUTHFI_AGENT_SECRET", "s"), false));
    }

    @Test
    void aPodWithNoCredentialAndNoConfigurationIsRefusedForWantOfAVersion() throws Exception {
        AuthFIException e = assertThrows(AuthFIException.class, () -> InstanceSettings.fromEnv(env(), false));
        assertTrue(e.getMessage().contains("AUTHFI_CONFIG_VERSION"));
    }

    @Test
    void observeIsAskedForAndNeverTheDefault() throws Exception {
        InstanceSettings s = InstanceSettings.fromEnv(env("AUTHFI_CONFIG_OBSERVE", "1"), false);
        assertTrue(s.config().isObserve());
        assertTrue(InstanceSettings.fromEnv(env(), true).config().isObserve());
        assertThrows(AuthFIException.class, () -> InstanceSettings.fromEnv(env("AUTHFI_CONFIG_OBSERVE", "yes"), false));
    }

    @Test
    void observeAndAnApprovedVersionTogetherAreRefused() throws Exception {
        assertThrows(AuthFIException.class, () -> InstanceSettings.fromEnv(
            env("AUTHFI_CONFIG_OBSERVE", "1", "AUTHFI_CONFIG_VERSION", "3", "AUTHFI_CONFIG_DIGEST", DIGEST), false));
    }

    @Test
    void observeWithNoEvidenceIsRefused() {
        Map<String, String> none = Map.of("AUTHFI_CONFIG_OBSERVE", "1");
        // No token file named, and none at the default path on this machine.
        if (!Files.exists(Path.of(Evidence.K8S_TOKEN_PATH))) {
            assertThrows(AuthFIException.class, () -> InstanceSettings.fromEnv(none, false));
        }
    }

    @Test
    void aMalformedVersionOrDigestIsRefused() throws Exception {
        assertThrows(AuthFIException.class, () -> InstanceSettings.fromEnv(
            env("AUTHFI_CONFIG_VERSION", "three", "AUTHFI_CONFIG_DIGEST", DIGEST), false));
        assertThrows(AuthFIException.class, () -> InstanceSettings.fromEnv(
            env("AUTHFI_CONFIG_VERSION", "3", "AUTHFI_CONFIG_DIGEST", "md5:abc"), false));
        assertThrows(AuthFIException.class, () -> InstanceSettings.fromEnv(
            env("AUTHFI_CONFIG_VERSION", "3"), false));
        assertThrows(AuthFIException.class, () -> InstanceSettings.fromEnv(
            env("AUTHFI_CONFIG_VERSION", "3", "AUTHFI_CONFIG_DIGEST", DIGEST, "AUTHFI_IMAGE_DIGEST", "sha256:ABC"), false));
    }

    @Test
    void aDeviceKeyIsRefusedByNameNotIgnored() throws Exception {
        AuthFIException e = assertThrows(AuthFIException.class, () -> InstanceSettings.fromEnv(
            env("AUTHFI_DEVICE_KEY_FILE", "/dev.key", "AUTHFI_CONFIG_VERSION", "3", "AUTHFI_CONFIG_DIGEST", DIGEST), false));
        assertEquals("device_evidence_unsupported", e.getCode());
    }

    @Test
    void anInstanceNeedsItsEvidenceAndItsConfiguration() {
        assertThrows(AuthFIException.class, () -> new InstanceSettings(null, new Configuration(1, DIGEST), null));
        assertThrows(AuthFIException.class, () -> new InstanceSettings(new Evidence("k8s", "/t"), null, null));
    }
}
