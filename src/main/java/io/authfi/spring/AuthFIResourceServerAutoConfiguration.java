package io.authfi.spring;

import com.nimbusds.jwt.SignedJWT;
import io.authfi.AuthFI;
import io.authfi.AuthFIException;
import io.authfi.auth.TokenVerifier;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.net.URI;
import java.text.ParseException;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Spring resource-server setup for AuthFI: a {@code JwtDecoder} backed by {@link TokenVerifier}, so only access tokens
 * ({@code typ} at+jwt) whose {@code aud} names {@code authfi.audience} are accepted, and the authority mapping for
 * {@code permissions} and {@code roles}. Active in a web application whose {@code authfi.tenant}, {@code issuer-uri} or
 * {@code jwk-set-uri} names an AuthFI tenant; startup fails when {@code authfi.audience} is not set.
 */
@AutoConfiguration(beforeName = {
    "org.springframework.boot.autoconfigure.security.oauth2.resource.servlet.OAuth2ResourceServerAutoConfiguration",
    "org.springframework.boot.autoconfigure.security.oauth2.resource.reactive.ReactiveOAuth2ResourceServerAutoConfiguration"})
@ConditionalOnWebApplication
@ConditionalOnClass(name = {
    "org.springframework.security.oauth2.jwt.JwtDecoder",
    "org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter"})
@Conditional(AuthFIResourceServerAutoConfiguration.AuthFITokens.class)
public class AuthFIResourceServerAutoConfiguration {

    private static final String JWT = "spring.security.oauth2.resourceserver.jwt.";
    private static final Pattern AUTHFI_ISSUER = Pattern.compile("https://([a-z0-9-]+)\\.authfi\\.io/?");

    /**
     * The verifier behind the decoder: the application's own {@code TokenVerifier} bean if it declares one (to change
     * algorithms or leeway), else one built for {@code authfi.audience}.
     */
    static TokenVerifier verifier(ObjectProvider<TokenVerifier> declared, Environment env) {
        TokenVerifier own = declared.getIfUnique();
        return own != null ? own : configuredVerifier(env);
    }

    static TokenVerifier configuredVerifier(Environment env) {
        List<String> audiences = Binder.get(env).bind("authfi.audience", Bindable.listOf(String.class))
            .orElse(List.of()).stream().filter(a -> !a.isBlank()).toList();
        // "${NAME}" left in a value is a variable nobody set, never an audience.
        if (audiences.isEmpty() || audiences.stream().anyMatch(a -> a.contains("${"))) {
            throw new IllegalStateException(
                "Set authfi.audience (environment variable AUTHFI_AUDIENCE) to the audience of this API: the "
                    + "client_id of the AuthFI application its access tokens are issued for.");
        }
        String issuer = env.getProperty(JWT + "issuer-uri");
        String tenant = env.getProperty("authfi.tenant");
        if (issuer != null) {
            Matcher m = AUTHFI_ISSUER.matcher(issuer);
            if (!m.matches() || (tenant != null && !tenant.equals(m.group(1)))) {
                throw new IllegalStateException(
                    JWT + "issuer-uri is " + issuer + ", which is not the issuer of authfi.tenant. Set it to "
                        + "https://<your tenant>.authfi.io or remove it.");
            }
            tenant = m.group(1);
        }
        String keys = authfiTenant(env.getProperty(JWT + "jwk-set-uri"));
        if (keys != null) {
            if (tenant == null && !keys.isEmpty()) tenant = keys;
            if (tenant == null || (!keys.isEmpty() && !keys.equals(tenant))) {
                throw new IllegalStateException(
                    JWT + "jwk-set-uri does not name the keys of authfi.tenant. Set authfi.tenant to your tenant and "
                        + "remove jwk-set-uri.");
            }
        }
        return AuthFI.client().tenant(tenant).apiKey("unused-for-verification").build()
            .verifier(audiences.toArray(String[]::new));
    }

    /**
     * The tenant an AuthFI URL names ({@code <tenant>.authfi.io} or {@code api.authfi.io/<tenant>}), empty for an
     * AuthFI URL that names none, and null for any other value.
     */
    static String authfiTenant(String url) {
        if (url == null) return null;
        URI uri;
        try {
            uri = URI.create(url.trim());
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (uri.getHost() == null) return null;
        String host = uri.getHost().toLowerCase(Locale.ROOT).replaceAll("\\.$", "");
        if (!host.equals("authfi.io") && !host.endsWith(".authfi.io")) return null;
        String label = host.equals("authfi.io") ? "" : host.substring(0, host.length() - ".authfi.io".length());
        if (label.equals("api")) {
            String[] path = uri.getPath().split("/");
            return path.length > 2 && !path[1].startsWith(".") ? path[1] : "";
        }
        return label.matches("[a-z0-9-]+") ? label : "";
    }

    /** Maps {@code permissions} to authorities and {@code roles} to {@code ROLE_} authorities. */
    @Bean
    @ConditionalOnMissingBean(JwtAuthenticationConverter.class)
    JwtAuthenticationConverter authfiJwtAuthenticationConverter() {
        var mapping = new AuthFIJwtAuthenticationConverter();
        var converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> mapping.convert(jwt).getAuthorities());
        return converter;
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    static class Servlet {
        @Bean
        @ConditionalOnMissingBean(JwtDecoder.class)
        JwtDecoder authfiJwtDecoder(ObjectProvider<TokenVerifier> declared, Environment env) {
            TokenVerifier verifier = verifier(declared, env);
            return token -> decode(verifier, token);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
    @ConditionalOnClass(name = "reactor.core.publisher.Mono")
    static class Reactive {
        @Bean
        @ConditionalOnMissingBean(ReactiveJwtDecoder.class)
        ReactiveJwtDecoder authfiReactiveJwtDecoder(ObjectProvider<TokenVerifier> declared, Environment env) {
            TokenVerifier verifier = verifier(declared, env);
            // The verifier may fetch keys, so it runs off the event loop.
            return token -> Mono.fromCallable(() -> decode(verifier, token)).subscribeOn(Schedulers.boundedElastic());
        }
    }

    static Jwt decode(TokenVerifier verifier, String token) {
        try {
            verifier.verify(token);
            SignedJWT parsed = SignedJWT.parse(token);
            Map<String, Object> claims = new LinkedHashMap<>(parsed.getJWTClaimsSet().getClaims());
            claims.replaceAll((name, value) -> value instanceof Date d ? d.toInstant() : value);
            return Jwt.withTokenValue(token)
                .headers(h -> h.putAll(parsed.getHeader().toJSONObject()))
                .claims(c -> c.putAll(claims))
                .build();
        } catch (AuthFIException e) {
            // Unreachable keys are the server's fault, not the token's.
            if (e.getStatus() >= 500) throw new JwtException(e.getMessage(), e);
            throw new BadJwtException(e.getMessage(), e);
        } catch (ParseException e) {
            throw new BadJwtException("Token verification failed: token_malformed", e);
        }
    }

    /** True when this application accepts AuthFI tokens, or has been told to with {@code authfi.audience}. */
    static class AuthFITokens implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            Environment env = context.getEnvironment();
            String issuer = env.getProperty(JWT + "issuer-uri");
            if (authfiTenant(issuer) != null || authfiTenant(env.getProperty(JWT + "jwk-set-uri")) != null) return true;
            if (env.getProperty("authfi.tenant") == null) return false;
            if (Binder.get(env).bind("authfi.audience", Bindable.listOf(String.class)).isBound()) return true;
            // A tenant used for the management API only, beside another provider's tokens, is left alone.
            return issuer == null
                && env.getProperty(JWT + "jwk-set-uri") == null
                && env.getProperty(JWT + "public-key-location") == null
                && env.getProperty("spring.security.oauth2.resourceserver.opaquetoken.introspection-uri") == null;
        }
    }
}
