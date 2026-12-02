package io.authfi.auth;

import com.nimbusds.jwt.JWTClaimsSet;

import java.text.ParseException;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/** Parsed and verified AuthFI JWT claims. */
public record AuthFIClaims(
    String sub,
    String email,
    String name,
    boolean emailVerified,
    String tenantId,
    String orgId,
    String orgSlug,
    String orgRole,
    List<String> roles,
    List<String> permissions,
    List<String> groups,
    long iat,
    long exp,
    String issuer,
    Map<String, Object> raw
) {
    static AuthFIClaims from(JWTClaimsSet jwt) {
        return new AuthFIClaims(
            jwt.getSubject() != null ? jwt.getSubject() : "",
            str(jwt, "email"),
            str(jwt, "name"),
            bool(jwt, "email_verified"),
            str(jwt, "tenant_id"),
            str(jwt, "org_id"),
            str(jwt, "org_slug"),
            str(jwt, "org_role"),
            strList(jwt, "roles"),
            strList(jwt, "permissions"),
            strList(jwt, "groups"),
            jwt.getIssueTime() != null ? jwt.getIssueTime().toInstant().getEpochSecond() : 0,
            jwt.getExpirationTime() != null ? jwt.getExpirationTime().toInstant().getEpochSecond() : 0,
            jwt.getIssuer() != null ? jwt.getIssuer() : "",
            Collections.unmodifiableMap(jwt.getClaims())
        );
    }

    /** The {@code aud} claim, whether the token carried a string or a list. */
    public List<String> audience() {
        Object a = raw.get("aud");
        if (a instanceof String one) return List.of(one);
        if (a instanceof List<?> many) return many.stream().map(Object::toString).toList();
        return List.of();
    }

    /** The agent acting for the subject ({@code act.sub}), or empty when the token is not delegated. */
    public String actor() {
        return raw.get("act") instanceof Map<?, ?> act && act.get("sub") != null ? act.get("sub").toString() : "";
    }

    /** A party named by a claim: its kind ({@code user}, {@code app} or {@code agent}) and id. */
    public record Party(String kind, String id) {
        @Override
        public String toString() {
            return kind + ":" + id;
        }
    }

    private static Party party(String value, String fallback) {
        for (String kind : List.of("user", "app", "agent")) {
            if (value.startsWith(kind + ":")) return new Party(kind, value.substring(kind.length() + 1));
        }
        return value.startsWith("agt_") ? new Party("agent", value) : new Party(fallback, value);
    }

    private boolean typedSubject() {
        return sub.startsWith("user:") || sub.startsWith("app:") || sub.startsWith("agent:");
    }

    /** The agent acting for the subject, or null when the token is not delegated. */
    public Party actorPrincipal() {
        return raw.get("act") instanceof Map<?, ?> act && act.get("sub") instanceof String s ? party(s, "app") : null;
    }

    /** Who the token is for: the subject, with its kind read from a typed subject, an {@code agt_} id or the client id. */
    public Party principal() {
        if (sub.startsWith("agt_")) return party(sub, "agent");
        if (!typedSubject() && actorPrincipal() == null && !clientId().isEmpty() && sub.equals(clientId())) {
            return party(sub, "app");
        }
        return party(sub, "user");
    }

    /** The shape of the token: {@code person}, {@code machine}, {@code agent} or {@code delegated}. */
    public String tokenKind() {
        Party actor = actorPrincipal();
        if (sub.startsWith("user:") || (actor != null && !typedSubject())) {
            return actor != null ? "delegated" : "person";
        }
        if (typedSubject()) return "agent".equals(principal().kind()) ? "agent" : "machine";
        if (sub.startsWith("agt_")) return "agent";
        if (!clientId().isEmpty() && sub.equals(clientId())) return "machine";
        return "person";
    }

    /** The {@code client_id} claim, or empty. The {@code azp} claim is not a client id. */
    public String clientId() {
        return raw.get("client_id") instanceof String s ? s : "";
    }

    /** The space-separated {@code scope} claim as a set. The {@code scp} claim is not read. */
    public java.util.Set<String> scopes() {
        Object v = raw.get("scope");
        if (v instanceof String s) {
            return s.isBlank() ? java.util.Set.of() : java.util.Set.copyOf(List.of(s.trim().split("\\s+")));
        }
        if (v instanceof List<?> l) {
            return l.stream().filter(String.class::isInstance).map(String.class::cast).collect(java.util.stream.Collectors.toUnmodifiableSet());
        }
        return java.util.Set.of();
    }

    public boolean hasPermission(String permission) {
        return permissions.contains(permission);
    }

    public boolean hasRole(String role) {
        return roles.contains(role);
    }

    public boolean inGroup(String group) {
        return groups.contains(group);
    }

    public boolean inOrg(String slug) {
        return slug.equals(orgSlug);
    }

    private static String str(JWTClaimsSet jwt, String key) {
        try {
            String v = jwt.getStringClaim(key);
            return v != null ? v : "";
        } catch (ParseException e) {
            return "";
        }
    }

    private static boolean bool(JWTClaimsSet jwt, String key) {
        try {
            Boolean v = jwt.getBooleanClaim(key);
            return Boolean.TRUE.equals(v);
        } catch (ParseException e) {
            return false;
        }
    }

    private static List<String> strList(JWTClaimsSet jwt, String key) {
        try {
            List<String> v = jwt.getStringListClaim(key);
            return v != null ? Collections.unmodifiableList(v) : Collections.emptyList();
        } catch (ParseException e) {
            return Collections.emptyList();
        }
    }
}
