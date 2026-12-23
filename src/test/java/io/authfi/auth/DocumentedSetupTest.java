package io.authfi.auth;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import io.authfi.filter.AuthFIFilter;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.security.oauth2.resource.servlet.OAuth2ResourceServerAutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.boot.context.annotation.ImportCandidates;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.ClassUtils;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

import static org.junit.jupiter.api.Assertions.*;

/** The same tokens through both documented ways of protecting an API: the servlet filter and a Spring resource server. */
class DocumentedSetupTest {

    static TokenVerifierTest.Keys keys;
    static HttpServer jwks;
    static Map<String, String> refused = new LinkedHashMap<>();
    static String accepted;

    @BeforeAll
    static void tokens() throws Exception {
        keys = TokenVerifierTest.Keys.generate();
        jwks = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        byte[] body = new JWKSet(List.of(keys.rsa().toPublicJWK())).toString().getBytes(StandardCharsets.UTF_8);
        jwks.createContext("/jwks", x -> {
            x.getResponseHeaders().add("Content-Type", "application/json");
            x.sendResponseHeaders(200, body.length);
            x.getResponseBody().write(body);
            x.close();
        });
        jwks.start();

        accepted = sign("at+jwt", claims().build());
        refused.put("access token for audience A", sign("at+jwt", claims().audience("api_a").build()));
        refused.put("access token with no audience", sign("at+jwt", claims().audience((String) null).build()));
        refused.put("ID token of a web client", sign("JWT", claims().audience("web_client").claim("nonce", "n").build()));
        refused.put("ID token naming this API", sign("JWT", claims().claim("nonce", "n").build()));
        refused.put("alg none", b64("{\"alg\":\"none\",\"typ\":\"at+jwt\",\"kid\":\"rsa1\"}") + "."
            + b64(claims().build().toString()) + ".");
        byte[] der = keys.rsa().toRSAPublicKey().getEncoded();
        String pem = "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der)
            + "\n-----END PUBLIC KEY-----\n";
        var hs = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("rsa1")
            .type(new JOSEObjectType("at+jwt")).build(), claims().build());
        hs.sign(new MACSigner(pem.getBytes(StandardCharsets.UTF_8)));
        refused.put("HS256 keyed with the public key", hs.serialize());
        refused.put("wrong issuer", sign("at+jwt", claims().issuer("https://other.authfi.io").build()));
        refused.put("expired", sign("at+jwt", claims().expirationTime(new Date(System.currentTimeMillis() - 3_600_000)).build()));
        var unknown = new RSAKeyGenerator(2048).keyID("nope").generate();
        refused.put("unknown key id", TokenVerifierTest.sign(unknown, JWSAlgorithm.RS256, "at+jwt", claims().build()));
    }

    @AfterAll
    static void stop() {
        jwks.stop(0);
    }

    static JWTClaimsSet.Builder claims() {
        return TokenVerifierTest.goodClaims()
            .claim("permissions", List.of("read:orders"))
            .claim("roles", List.of("admin"));
    }

    static String sign(String typ, JWTClaimsSet c) throws Exception {
        return TokenVerifierTest.sign(keys.rsa(), JWSAlgorithm.RS256, typ, c);
    }

    static String b64(String s) {
        return Base64URL.encode(s).toString();
    }

    record Outcome(int status, Set<String> authorities) {}

    static Outcome call(Filter filter, String token) throws Exception {
        var request = new MockHttpServletRequest("GET", "/api/orders");
        request.setServletPath("/api/orders");
        request.addHeader("Authorization", "Bearer " + token);
        var response = new MockHttpServletResponse();
        var authorities = new HashSet<String>();
        var reached = new boolean[1];
        filter.doFilter(request, response, (q, r) -> {
            reached[0] = true;
            var auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth != null) {
                authorities.addAll(auth.getAuthorities().stream().map(GrantedAuthority::getAuthority)
                    .collect(Collectors.toSet()));
            }
        });
        return new Outcome(reached[0] ? 200 : response.getStatus(), authorities);
    }

    static void table(String path, Filter filter) throws Exception {
        List<String> wrong = new ArrayList<>();
        for (var row : refused.entrySet()) {
            int status = call(filter, row.getValue()).status();
            System.out.println("TABLE | " + path + " | " + row.getKey() + " | " + status);
            if (status != 401) wrong.add(row.getKey() + " -> " + status);
        }
        int status = call(filter, accepted).status();
        System.out.println("TABLE | " + path + " | accepted access token | " + status);
        if (status != 200) wrong.add("accepted access token -> " + status);
        assertEquals(List.of(), wrong, path);
    }

    @Test
    void servletFilter() throws Exception {
        table("filter", new AuthFIFilter(TokenVerifierTest.verifierFor(keys), "read:orders"));
    }

    static Class<?>[] authfiAutoConfigurations() {
        var loader = DocumentedSetupTest.class.getClassLoader();
        return StreamSupport.stream(ImportCandidates.load(AutoConfiguration.class, loader).spliterator(), false)
            .filter(n -> n.startsWith("io.authfi."))
            .map(n -> ClassUtils.resolveClassName(n, loader))
            .toArray(Class<?>[]::new);
    }

    @Test
    void springResourceServer() {
        new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(authfiAutoConfigurations()))
            .withConfiguration(AutoConfigurations.of(SecurityAutoConfiguration.class, OAuth2ResourceServerAutoConfiguration.class))
            .withPropertyValues(
                "authfi.tenant=test",
                "authfi.audience=" + TokenVerifierTest.AUD,
                "authfi.api-key=sk_test",
                "spring.security.oauth2.resourceserver.jwt.issuer-uri=https://test.authfi.io",
                "spring.security.oauth2.resourceserver.jwt.jwk-set-uri=http://127.0.0.1:" + jwks.getAddress().getPort() + "/jwks")
            // Stands in for the tenant's published keys; the auto-configuration builds its own when none is declared.
            .withBean(TokenVerifier.class, () -> TokenVerifierTest.verifierFor(keys))
            .run(context -> {
                Filter chain = context.getBean("springSecurityFilterChain", Filter.class);
                table("spring", chain);
                assertEquals(Set.of("read:orders", "ROLE_admin"), call(chain, accepted).authorities());
            });
    }
}
