package io.authfi.spring;

import io.authfi.AuthFI;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.stream.Stream;

/**
 * Spring Boot auto-configuration for AuthFI.
 *
 * <p>Three usage modes auto-activate based on properties set under {@code authfi.*}:
 *
 * <ul>
 *   <li>Customer app + API key — {@code authfi.tenant} + {@code authfi.api-key}</li>
 *   <li>Customer app + service identity — {@code authfi.tenant} + {@code authfi.client-id} / {@code authfi.client-secret}</li>
 *   <li>Agent process — {@code authfi.tenant} + {@code authfi.agent.id} / {@code authfi.agent.secret}</li>
 * </ul>
 *
 * <p>Token verification for a Spring resource server is {@link AuthFIResourceServerAutoConfiguration}.
 *
 * <p>If {@code authfi.permission-sync.enabled=true} (default), {@link PreAuthorizeScanner}
 * walks every controller's {@code @PreAuthorize} annotations on boot and syncs the
 * implied permission catalog to AuthFI.
 */
@Configuration
@ConditionalOnClass(AuthFI.class)
@ConditionalOnProperty(prefix = "authfi", name = "tenant")
@EnableConfigurationProperties(AuthFIProperties.class)
public class AuthFIAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    @Conditional(Credentials.class)
    public AuthFI authfi(AuthFIProperties props) {
        // Agent mode wins if explicit agent creds are present.
        if (props.getAgent() != null
            && props.getAgent().getId() != null
            && props.getAgent().getSecret() != null) {
            return AuthFI.agent()
                .tenant(props.getTenant())
                .agentId(props.getAgent().getId())
                .agentSecret(props.getAgent().getSecret())
                .baseUrl(props.getBaseUrl())
                .build();
        }
        // Service identity (OAuth2 client_credentials)
        if (props.getClientId() != null && props.getClientSecret() != null) {
            return AuthFI.service()
                .tenant(props.getTenant())
                .clientId(props.getClientId())
                .clientSecret(props.getClientSecret())
                .baseUrl(props.getBaseUrl())
                .build();
        }
        // API key (default)
        return AuthFI.client()
            .tenant(props.getTenant())
            .apiKey(props.getApiKey())
            .baseUrl(props.getBaseUrl())
            .build();
    }

    /**
     * Inner configuration — silent permission-catalog sync by scanning {@code @PreAuthorize}.
     * Skip by setting {@code authfi.permission-sync.enabled=false}.
     */
    @Configuration
    @ConditionalOnProperty(
        prefix = "authfi.permission-sync",
        name = "enabled",
        havingValue = "true",
        matchIfMissing = true)
    public static class AuthFIPermissionSyncConfiguration {

        @Bean
        @ConditionalOnClass(name = "org.springframework.security.access.prepost.PreAuthorize")
        @ConditionalOnMissingBean
        public PreAuthorizeScanner preAuthorizeScanner(ObjectProvider<AuthFI> authfi, ApplicationContext context) {
            AuthFI client = authfi.getIfAvailable();
            return client == null ? null : new PreAuthorizeScanner(client, context);
        }
    }

    /** A management client is built only when a credential is configured; an API that verifies tokens needs none. */
    static class Credentials implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            return Stream.of("api-key", "client-id", "client-secret", "agent.id", "agent.secret")
                .anyMatch(name -> context.getEnvironment().getProperty("authfi." + name) != null);
        }
    }
}
