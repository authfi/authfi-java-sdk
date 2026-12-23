# Upgrading from 0.3.x to 0.4.1

Change your code and configuration, then rebuild. Replacing only the jar stops with `NoSuchMethodError`.

## 1. Token verification in Java

Give the verifier your API's audience. Build it once and reuse it: it keeps the signing keys.

```java
// 0.3.x
AuthFIClaims claims = authfi.auth().verifyHeader(header);

// 0.4.1
TokenVerifier verifier = authfi.verifier("<audience of your API>");
AuthFIClaims claims = verifier.verifyHeader(header);
```

`requirePermissions`, `requireRole` and `requireOrg` are now called on the same `verifier`.

## 2. The servlet filter

```java
// 0.3.x
new AuthFIFilter(authfi, "read:orders");

// 0.4.1
new AuthFIFilter(verifier, "read:orders");
```

## 3. Spring resource server

Add to your configuration:

```yaml
authfi:
  tenant: acme
  audience: <audience of your API>
```

An application that names its AuthFI tenant in `authfi.tenant`, `issuer-uri` or `jwk-set-uri` does not start without
`authfi.audience`. An unset variable, such as `${AUTHFI_AUDIENCE}` with no value, counts as not set.

A `JwtDecoder` bean of your own takes precedence, and then the checks are yours: it must check that `aud` names your
API and that the header `typ` is `at+jwt`. If you declared one only to check the audience, remove it.

## 4. What your callers send

- The access token, not the ID token.
- An access token whose `aud` is your audience. Without a `resource` parameter that is the `client_id` of the
  application that asked for the token; see "Which audience to set" in the [README](README.md).

## 5. Answers that differ

- A refusal is `401` with a `token_*` code; the filter's body is `{"error":"<code>"}`.
- Signing keys that cannot be fetched give `503` from the filter.
