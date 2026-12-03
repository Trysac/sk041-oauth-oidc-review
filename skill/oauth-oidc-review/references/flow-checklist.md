# OAuth2 / OIDC Flow Security Checklist (Lite)

## 1. Authorization Code + PKCE (Client & Provider)
- [ ] `SK041-R01`: `code_challenge` and `code_challenge_method=S256` sent on `/authorize`; `code_verifier` sent on `/token`.
- [ ] `SK041-R02`: Unpredictable `state` and OIDC `nonce` bound to the user session and verified on callback.
- [ ] `SK041-R05`: `redirect_uri` matched by exact equality without `*` wildcards or prefix checks.
- [ ] `SK041-R07`: Legacy `response_type=token` (implicit) and `grant_type=password` disabled.

## 2. JWT & ID Token Validation (Client, API & Provider)
- [ ] `SK041-R03`: Signature verified against trusted JWKS/public key; `alg: none` rejected; asymmetric algorithm allowlist pinned (`RS256`, `ES256`).
- [ ] `SK041-R04`: `iss` (issuer), `aud` (audience), and `exp` (expiration) claims validated on every token.

## 3. Token Storage & Client Hygiene
- [ ] `SK041-R06`: `access_token`, `id_token`, and `refresh_token` never written to `localStorage`, `sessionStorage`, URL query strings, or logs.
- [ ] `SK041-R08`: Least-privilege scopes requested; `client_secret` loaded from a secret manager rather than hardcoded.
