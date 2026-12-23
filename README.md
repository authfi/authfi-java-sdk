# AuthFI Java SDK

Official Java SDK for [AuthFI](https://authfi.io) — the identity control plane.
**One artifact, one dep, three usage modes** (customer web app, customer service, AI agent process).

```xml
<dependency>
    <groupId>io.authfi</groupId>
    <artifactId>authfi-sdk</artifactId>
    <version>0.4.1</version>
</dependency>
```

Upgrading from 0.3? Read [UPGRADING.md](UPGRADING.md).

## TL;DR — Spring Boot users

Use Spring's OAuth2 Resource Server starter, add this SDK, and name your tenant and your API's audience. `@PreAuthorize` and `@AuthenticationPrincipal Jwt` work as usual.

```yaml
# application.yml
authfi:
  tenant: acme
  audience: ${AUTHFI_AUDIENCE}   # one value, or a list
```

The SDK provides the `JwtDecoder`. It accepts only access tokens (`typ` `at+jwt`) whose `aud` names your API, with the same checks as [Verifying tokens in your API](#verifying-tokens-in-your-api). An application that sets `spring.security.oauth2.resourceserver.jwt.issuer-uri` or `jwk-set-uri` to its AuthFI tenant gets the same decoder. Startup fails if `authfi.audience` is not set, or names a variable that has no value. A `JwtDecoder` bean of your own takes precedence and must check `aud` and `typ` `at+jwt` itself.

### Which audience to set

An API's audience is the `client_id` of an AuthFI application.

| The client asks for a token | `aud` in the access token | Set `authfi.audience` to |
|---|---|---|
| without naming a resource | its own `client_id` | that client's `client_id` |
| with `resource=<your API's client_id>` | your API's `client_id` | your API's `client_id` |

A sign-in client may name a resource listed in its allowed audiences. A machine client (`client_credentials`) may name one it has been granted access to.

```java
@RestController
class UsersController {

    @GetMapping("/api/users")
    @PreAuthorize("hasAuthority('read:users')")    // ← stock Spring Security
    List<User> list() { ... }

    @GetMapping("/api/me")
    User me(@AuthenticationPrincipal Jwt jwt) {    // ← stock Spring Security
        return userService.find(jwt.getSubject());
    }
}
```

Add a credential only if you also want to call the management API (users, orgs, agents, audit logs):

```yaml
authfi:
  tenant: acme
  client-id: ${AUTHFI_CLIENT_ID}
  client-secret: ${AUTHFI_CLIENT_SECRET}
```

```java
@Autowired AuthFI authfi;
authfi.users().list();
authfi.agents().register(userJwt, "Triage bot", "...", AgentType.DELEGATED);
```

The starter:

- Maps the token's claims so `permissions[]` claim values land as bare authorities (`hasAuthority('read:users')` not `'SCOPE_read:users'`) and `roles[]` get a `ROLE_` prefix (`hasRole('admin')`).
- Auto-scans every `@PreAuthorize` annotation at boot, extracts permission literals, and syncs the catalog to the AuthFI console — devs never call `permissions().register(...)` manually. Disable with `authfi.permission-sync.enabled=false`.

## Three usage modes

```java
// 1. Customer web app — API key (simplest)
AuthFI authfi = AuthFI.client()
    .tenant("acme")
    .apiKey("sk_live_...")
    .build();

// 2. Customer service — OAuth2 client_credentials
AuthFI authfi = AuthFI.service()
    .tenant("acme")
    .clientId("FIC-abc123")
    .clientSecret("FIS-xyz...")
    .build();

// 3. AI agent process — AuthFI Agent Profile
AuthFI agent = AuthFI.agent().fromEnv().build();
// reads AUTHFI_TENANT / AUTHFI_AGENT_ID
//     + AUTHFI_AGENT_PRIVATE_KEY_FILE (or _PRIVATE_KEY) and AUTHFI_AGENT_KEY_ID
//     legacy: AUTHFI_AGENT_SECRET
```

## Agentic — the AuthFI Agent Profile

Three phases. Owner registers, agent runs, gated actions wait for human approval.

### How the agent authenticates

**The agent holds its own Ed25519 keypair and proves possession by signing a short assertion**
(RFC 7523 §2.2 `private_key_jwt`). The private half never leaves the process and is never sent to
AuthFI.

This is the only method the platform advertises — its discovery document
(`/.well-known/agent-configuration`) lists
`"token_endpoint_auth_methods_supported": ["private_key_jwt"]` and nothing else. **Registering an
agent with a public JWK issues no client secret at all**, and the server picks the credential from
the agent's stored record rather than from the request, so a key-registered agent cannot fall back
to a secret. A downgrade no caller can ask for is a downgrade no attacker can force.

Generate a key:

```sh
openssl genpkey -algorithm ed25519 -out agent.key
openssl pkey -in agent.key -pubout -outform DER | tail -c 32 | basenc --base64url | tr -d '='
# register that 32-byte value as the JWK "x", with a kid you choose
```

### Phase 1 — owner registers the agent (one-time)

Runs inside the customer's web app, with the logged-in user's Bearer token:

```java
AgentCredentials creds = authfi.agents().register(
    userBearerToken,
    "Inbox triage bot",
    "Summarizes new mail every 5min",
    AgentType.DELEGATED);
// creds.agentId() — keep it. clientSecret() is empty for a key-registered agent.
```

### Phase 2 — agent process bootstraps and runs

The agent process embeds the SDK with its own identity. The token cache + auto-refresh is invisible to caller code:

```java
// Key-based (what the platform expects)
AuthFI agent = AuthFI.agent()
    .tenant("acme")
    .agentId("agt_...")
    .agentPrivateKey(Files.readString(Path.of("/run/secrets/agent.key")))
    .agentKeyId("key-1")
    .build();

// or entirely from the environment
AuthFI fromEnv = AuthFI.agent().fromEnv().build();

// Capability check — no JWT decoding
if (!agent.agentAuth().can("summarize_email")) return;

// Normal work, no HIL needed
Summary s = llm.summarize(email);
```

### Phase 3 — gated action, one line

For HIL-required actions, `guard` wraps capability check → approval request → bounded poll with exponential backoff → execution. No `while (status.isPending())` loop in your code:

```java
agent.agentAuth().guard("send_email_external", Map.of("to", boss), () -> {
    smtp.send(boss, "Daily summary", body);
    return null;
});
// Throws ApprovalDeniedException on deny / expire / timeout — pick one switch.
```

The request is signed with the agent's key and sent to the approval endpoint the deployment advertises;
no client secret is involved. Or do it manually with the sealed `Approval` result:

```java
ApprovalRequest req = agent.agentAuth().requestApproval("send_external", Map.of(...));
Approval decision = agent.agentAuth().awaitDecision(req.approvalId(), Duration.ofMinutes(5));

if (decision instanceof Approval.Approved a) { ... }
else if (decision instanceof Approval.Denied d) { ... }
else if (decision instanceof Approval.Expired e) { ... }
else if (decision instanceof Approval.TimedOut t) { ... }
```

### User portal — managing the agents one has authorized

In the user-facing web app:

```java
authfi.myAgents().list(userJwt);
authfi.myAgents().approvals(userJwt);
authfi.myAgents().resolve(userJwt, approvalId, /* approved */ true);
authfi.myAgents().revoke(userJwt, agentId);
authfi.myAgents().activity(userJwt, agentId);
```

## Verifying tokens in your API

```java
TokenVerifier verifier = authfi.verifier("api_orders");   // your API's audience
AuthFIClaims claims = verifier.verifyHeader(request.getHeader("Authorization"));
```

The verifier accepts only access tokens (`typ` `at+jwt`) signed with EdDSA, ES256, PS256 or RS256, and with
ML-DSA-44 or ML-DSA-44+Ed25519 once you name them, by a key the issuer publishes, whose `iss` is your tenant, whose `aud` names your API, and which has not expired. A
user's token, an agent's token and a token an agent holds for a person all verify the same way. An ID token,
a token for another API, or a token with no audience is refused with a `token_*` code
(`AuthFIException.getCode()`). The audience is required: a verifier without one cannot be built.

### Algorithms

| `alg` | Signature | Key source |
|---|---|---|
| `ES256`, `PS256`, `RS256`, `EdDSA` | classical | the tenant's JWKS (`/.well-known/jwks.json`) |
| `ML-DSA-44` | pure ML-DSA-44 (FIPS 204) | the tenant's PQ JWKS (`/.well-known/jwks-pq.json`), `kty` `AKP` |
| `ML-DSA-44-Ed25519` | composite: ML-DSA-44 and Ed25519 over the same message, 2,484 bytes | the PQ JWKS, `kty` `AKP` |

The two ML-DSA algorithms are checked only against the PQ JWKS, by `kid`, and the key must carry the same `alg`
as the token. The composite is accepted only when both signatures verify; a token naming the composite is never
checked as a classical token. If the PQ JWKS cannot be fetched, the token is refused (`503`,
`token_key_unknown`). The ML-DSA code is Bouncy Castle (`bcprov-jdk18on` 1.87, pure Java). A token is also about
3.9 KB when composite, so size your header limits for that.

The app pins the algorithm; the token never chooses it. By default a verifier accepts the classical four only, so
an ML-DSA token is refused until you name an ML-DSA algorithm. Naming any pins the verifier to exactly the names given
(classical passes only if also named, for a migration window), and a token whose `alg` is not named is refused before
any key is fetched. An empty or unknown name is a configuration error (`IllegalArgumentException`).

```java
TokenVerifier verifier = TokenVerifier.builder(config).audience("api_orders")
    .algorithms("ES256", "ML-DSA-44-Ed25519").build();   // migration window: classical and composite
```

#### ML-DSA-87 agent tokens (opt-in)

agent-identity can sign an agent access token with the project's ML-DSA-87 key. The verifier accepts it only after
you opt in; with the option off (the default) `ML-DSA-87` is on no allow-list and its keys are not read from the PQ JWKS.

```java
TokenVerifier verifier = TokenVerifier.builder(config).audience("api_orders")
    .acceptMlDsa87AgentTokens(true).build();   // adds ML-DSA-87 to whatever algorithms you accept
```

The key comes from the PQ JWKS (`kty` `AKP`, `alg` `ML-DSA-87`, public key 2,592 bytes) and must carry the same `alg`
as the token header; there is no fallback to another key or algorithm. The signature is pure ML-DSA-87 over the JWS
signing input with the empty context, exactly 4,627 bytes (6,170 base64url characters). An ML-DSA-87 key never
verifies an ML-DSA-44 or composite token, nor the reverse. The 16 KiB token limit and the 64 KiB key-set limit still apply.

Configuration objects print identifiers only; keys, secrets and tokens never appear in `toString`, logs or
exception messages.

## Migration from incumbents — one URL change

| If you currently use | Change |
|---|---|
| Okta + Spring | `issuer-uri: https://acme.okta.com` → `https://acme.authfi.io`, and set `authfi.audience` |
| Auth0 + Spring | `issuer-uri: https://acme.auth0.com/` → `https://acme.authfi.io`, and set `authfi.audience` |
| Cognito + Spring | same |

Your `@PreAuthorize` annotations don't change.

## Full module list

| Module                   | What it wraps                                                   | Auth                     |
|--------------------------|-----------------------------------------------------------------|--------------------------|
| `authfi.verifier(aud...)`| Access-token verification: EdDSA, ES256, PS256, RS256, ML-DSA-44, ML-DSA-44+Ed25519; iss, aud, exp, typ | n/a (verification only)  |
| `authfi.users()`         | User CRUD, role/group assignment, block/unblock                 | API key / service        |
| `authfi.orgs()`          | Org CRUD, members, SSO config, branding                          | API key / service        |
| `authfi.permissions()`   | Permission catalog sync, role-permission binding                 | API key / service        |
| `authfi.me()`            | `/me`, `/userinfo`, change own password, security-score          | end-user JWT             |
| `authfi.sessions()`      | List/revoke own sessions; admin per-user views                   | mixed                    |
| `authfi.mfa()`           | TOTP enroll/verify/list/unenroll                                  | end-user JWT             |
| `authfi.auditLogs()`     | Audit log search (limit/offset/since)                            | API key / service        |
| `authfi.tokenIntrospection()` | RFC 7662 introspect + RFC 7009 revoke                       | none (public)            |
| `authfi.discovery()`     | `.well-known/{openid-configuration, jwks, smart-configuration, agent-configuration}` | none |
| `authfi.connect()`       | Cloud credentials — GCP, AWS, Azure, OCI                         | API key / service        |
| `authfi.agents()`        | Owner-driven agent registration (Phase 1)                         | end-user JWT             |
| `authfi.myAgents()`      | End-user portal for managing one's agents (Phase 4)               | end-user JWT             |
| `authfi.agentAuth()`     | AuthFI Agent Profile — token, request-approval, guard, can (Phase 2 & 3)           | agent_credentials        |
| `authfi.aiAgentRegistry()` | Admin: AI agent identity registry CRUD                          | API key / service        |
| `authfi.aiRuns()`        | Admin: AI run lifecycle (+ taint / restore / revoke)              | API key / service        |
| `authfi.mcpTools()`      | Admin: MCP tool catalog                                           | API key / service        |
| `authfi.mcpCalls()`      | Admin: MCP call audit                                             | API key / service        |

## OAuth2 token exchange (RFC 8693 on-behalf-of)

```java
String scopedToken = authfi.onBehalfOf(userAccessToken).token("read:patients");
```

## Running tests

```bash
mvn test
```

## License

Apache-2.0
