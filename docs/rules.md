# Rule Reference (SK041-R01 .. SK041-R08)

## SK041-R01 — Authorization code flow without PKCE

- **What**: Detects authorization code requests (`response_type=code`, `AuthCodeURL`, `/authorize`) that omit PKCE (`code_challenge`, `code_verifier`, `S256`) or downgrade to `plain`.
- **Why**: Without PKCE (RFC 7636), intercepted authorization codes can be exchanged by attackers in public and confidential clients.
- **Fix**: Generate a high-entropy `code_verifier` and pass `code_challenge` with `code_challenge_method=S256`.
- **Heuristic caveat**: Single-file analysis inspects the file initiating the flow; if PKCE parameters are injected by middleware in another file, review the call chain manually.

## SK041-R02 — Missing or unverified state or nonce

- **What**: Detects authorization flows that omit or disable `state` or OIDC `nonce` parameters.
- **Why**: Missing `state` enables login CSRF; missing `nonce` allows ID token replay attacks.
- **Fix**: Bind cryptographically random `state` and `nonce` values to the caller's session cookie and verify both on callback.
- **Heuristic caveat**: Static scanning verifies presence and non-empty configuration within the file.

## SK041-R03 — Unverified JWT signature, `alg: none`, or unpinned algorithm

- **What**: Flags `alg: none`, `verify_signature: False`, `ParseUnverified`, or JWT verification calls that do not pin an explicit algorithm list.
- **Why**: Accepting `none` or unpinned algorithms allows token forgery and RS256-to-HS256 key confusion.
- **Fix**: Enforce an explicit asymmetric algorithm allowlist (`RS256`, `ES256`, `EdDSA`) during signature verification.
- **Heuristic caveat**: Custom wrapper functions around library verifiers may pin algorithms inside helper modules.

## SK041-R04 — Missing validation of `iss`, `aud`, or `exp` claims

- **What**: Flags JWT verification calls that disable or omit issuer (`iss`), audience (`aud`), or expiration (`exp`) checks.
- **Why**: Accepting tokens without `aud` or `iss` validation permits cross-service token replay from other tenants or applications.
- **Fix**: Require and verify `iss`, `aud`, and `exp` in the JWT validation options.
- **Heuristic caveat**: Heuristic checks look for claim verification options in the same file as the decode/verify call.

## SK041-R05 — `redirect_uri` with wildcards or prefix matching

- **What**: Detects `redirect_uri` configurations containing `*` or validated via `startsWith` / `HasPrefix`.
- **Why**: Wildcard and prefix matching enable open redirects and authorization code exfiltration via subdomain or path traversal tricks.
- **Fix**: Use exact string equality against a static allowlist of complete redirect URIs.
- **Heuristic caveat**: Pattern matches lines mentioning `redirect_uri` alongside wildcard or prefix predicates.

## SK041-R06 — Tokens in `localStorage`, URL, or logs

- **What**: Detects `access_token`, `id_token`, or `refresh_token` written to `localStorage`/`sessionStorage`, URL query strings, or application logs.
- **Why**: Web Storage is readable by any XSS payload; URLs and logs leak bearer tokens through proxies, browser history, and log aggregators.
- **Fix**: Use BFF `HttpOnly; Secure; SameSite` cookies or in-memory storage, `Authorization: Bearer` headers, and structured log redaction.
- **Heuristic caveat**: Only inspects explicit token key names.

## SK041-R07 — Implicit flow or Resource Owner Password Credentials grant

- **What**: Flags `response_type=token`, `response_type=id_token`, or `grant_type=password`.
- **Why**: Implicit flow exposes tokens in browser URL fragments; password grant exposes raw user credentials to the client.
- **Fix**: Replace with Authorization Code + PKCE or Client Credentials.
- **Heuristic caveat**: Legacy test mocks referencing `grant_type=password` will also trigger this rule.

## SK041-R08 — Excessive scopes or hardcoded `client_secret`

- **What**: Detects wildcard/full-admin scopes (`*`, `admin:*`, `full_access`) or literal `client_secret` values in source and configuration.
- **Why**: Hardcoded secrets leak via version control; broad scopes amplify the blast radius of a compromised token.
- **Fix**: Inject `client_secret` from a secret store at runtime and scope tokens to least privilege.
- **Heuristic caveat**: Environment variable placeholders such as `${CLIENT_SECRET}` are excluded.
