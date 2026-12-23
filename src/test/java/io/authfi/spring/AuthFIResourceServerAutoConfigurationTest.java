package io.authfi.spring;

import io.authfi.AuthFI;
import io.authfi.auth.TokenVerifier;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.security.oauth2.resource.servlet.OAuth2ResourceServerAutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.boot.context.annotation.ImportCandidates;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.util.ClassUtils;

import java.lang.reflect.Field;
import java.util.List;
import java.util.stream.StreamSupport;

import static org.junit.jupiter.api.Assertions.*;

class AuthFIResourceServerAutoConfigurationTest {

    private static final String ISSUER_URI = "spring.security.oauth2.resourceserver.jwt.issuer-uri=";

    private static final String JWK_SET_URI = "spring.security.oauth2.resourceserver.jwt.jwk-set-uri=";

    private static AutoConfigurations authfi() {
        var loader = AuthFIResourceServerAutoConfigurationTest.class.getClassLoader();
        return AutoConfigurations.of(StreamSupport.stream(ImportCandidates.load(AutoConfiguration.class, loader).spliterator(), false)
            .filter(n -> n.startsWith("io.authfi."))
            .map(n -> ClassUtils.resolveClassName(n, loader))
            .toArray(Class<?>[]::new));
    }

    private static WebApplicationContextRunner app(String... properties) {
        return new WebApplicationContextRunner()
            .withConfiguration(authfi())
            .withConfiguration(AutoConfigurations.of(SecurityAutoConfiguration.class, OAuth2ResourceServerAutoConfiguration.class))
            .withPropertyValues(properties);
    }

    private static void failsAskingForTheAudience(String... properties) {
        app(properties).run(context -> {
            assertNotNull(context.getStartupFailure(), "startup must fail");
            Throwable root = context.getStartupFailure();
            while (root.getCause() != null) root = root.getCause();
            assertTrue(root.getMessage().contains("Set authfi.audience"), root.getMessage());
        });
    }

    @Test
    void tenantWithoutAudienceFailsAtStartup() {
        failsAskingForTheAudience("authfi.tenant=acme");
        failsAskingForTheAudience("authfi.tenant=acme", "authfi.api-key=sk_test");
    }

    @Test
    void authfiIssuerUriWithoutAudienceFailsAtStartup() {
        failsAskingForTheAudience(ISSUER_URI + "https://acme.authfi.io");
        failsAskingForTheAudience(ISSUER_URI + "https://acme.authfi.io/", "authfi.tenant=acme");
    }

    @Test
    void tenantAndAudienceAreEnough() {
        app("authfi.tenant=acme", "authfi.audience=api_orders,api_billing").run(context -> {
            assertNull(context.getStartupFailure());
            assertEquals(1, context.getBeansOfType(JwtDecoder.class).size());
            assertEquals(0, context.getBeansOfType(AuthFI.class).size());
            Field audiences = TokenVerifier.class.getDeclaredField("audiences");
            audiences.setAccessible(true);
            TokenVerifier built = AuthFIResourceServerAutoConfiguration.configuredVerifier(context.getEnvironment());
            assertEquals(List.of("api_orders", "api_billing"), audiences.get(built));
        });
    }

    @Test
    void anApplicationWithItsOwnDecoderNeedsNoAudience() {
        app("authfi.tenant=acme").withBean("own", JwtDecoder.class, () -> token -> null).run(context -> {
            assertNull(context.getStartupFailure());
            assertFalse(context.containsBean("authfiJwtDecoder"));
        });
    }

    @Test
    void anIssuerThatIsNotTheTenantsFailsAtStartup() {
        app("authfi.tenant=acme", "authfi.audience=api_orders", ISSUER_URI + "https://other.authfi.io")
            .run(context -> assertNotNull(context.getStartupFailure()));
    }

    @Test
    void anotherProvidersResourceServerIsLeftAlone() {
        app("authfi.tenant=acme", "authfi.api-key=sk_test", ISSUER_URI + "https://login.example.com").run(context -> {
            assertNull(context.getStartupFailure());
            assertFalse(context.containsBean("authfiJwtDecoder"));
            assertFalse(context.containsBean("authfiJwtAuthenticationConverter"));
        });
    }

    @Test
    void anUnresolvedPlaceholderIsNoAudience() {
        failsAskingForTheAudience("authfi.tenant=acme", "authfi.audience=${AUTHFI_AUDIENCE}");
        failsAskingForTheAudience(ISSUER_URI + "https://acme.authfi.io", "authfi.audience=api_orders,${SECOND_AUDIENCE}");
    }

    @Test
    void anAuthfiJwkSetUriWithoutAudienceFailsAtStartup() {
        for (String uri : List.of("https://acme.authfi.io/.well-known/jwks.json",
                "https://ACME.AuthFI.io:443/.well-known/jwks.json", "https://api.authfi.io/acme/.well-known/jwks.json")) {
            failsAskingForTheAudience(JWK_SET_URI + uri);
            failsAskingForTheAudience(JWK_SET_URI + uri, "authfi.tenant=acme");
        }
    }

    @Test
    void anAuthfiJwkSetUriGetsTheSdkDecoder() {
        app(JWK_SET_URI + "https://acme.authfi.io/.well-known/jwks.json", "authfi.audience=api_orders").run(context -> {
            assertNull(context.getStartupFailure());
            assertTrue(context.containsBean("authfiJwtDecoder"));
            // {"alg":"RS256","typ":"JWT"}.{}.x : an ID token is refused before any key is fetched.
            var refusal = assertThrows(BadJwtException.class,
                () -> context.getBean(JwtDecoder.class).decode("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.e30.eA"));
            assertTrue(refusal.getMessage().contains("token_not_access_token"), refusal.getMessage());
        });
    }

    @Test
    void aJwkSetUriOfAnotherTenantOrBesideAnotherIssuerFailsAtStartup() {
        String jwks = JWK_SET_URI + "https://other.authfi.io/.well-known/jwks.json";
        app(jwks, "authfi.tenant=acme", "authfi.audience=api_orders")
            .run(context -> assertNotNull(context.getStartupFailure()));
        app(jwks, "authfi.audience=api_orders", ISSUER_URI + "https://login.example.com")
            .run(context -> assertNotNull(context.getStartupFailure()));
    }

    @Test
    void reactiveApplicationsGetTheSameChecks() {
        new ReactiveWebApplicationContextRunner().withConfiguration(authfi())
            .withPropertyValues("authfi.tenant=acme", "authfi.audience=api_orders")
            .run(context -> {
                ReactiveJwtDecoder decoder = context.getBean(ReactiveJwtDecoder.class);
                // {"alg":"RS256","typ":"JWT"}.{}.x : an ID token is refused before any key is fetched.
                var idToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.e30.eA";
                var refusal = assertThrows(BadJwtException.class, () -> decoder.decode(idToken).block());
                assertTrue(refusal.getMessage().contains("token_not_access_token"), refusal.getMessage());
            });
    }
}
