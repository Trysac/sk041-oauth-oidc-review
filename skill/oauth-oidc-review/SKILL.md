---
name: oauth-oidc-review
description: "Review OAuth2/OIDC implementations in code and config: PKCE, state/nonce, JWT validation, redirect URI matching, token storage and scopes. Provider-neutral; works on files only."
metadata:
  version: "1.0.0"
---

# OAuth2 / OIDC Security Review (Lite Skill)

## When to Use

Activate this skill when the user asks to:
- Review an OAuth2 or OpenID Connect (OIDC) login flow or callback handler.
- Audit JWT verification logic (`jwt.verify`, `jwt.decode`, `id_token`, `alg`, `iss`, `aud`, `exp`).
- Inspect `redirect_uri`, `code_verifier`, `localStorage` token storage, or OAuth client configuration files.

## When NOT to use

- Configuring an identity provider tenant (Entra, Okta, Keycloak): the skill reviews your code and config, not the provider console.
- Webhook signature verification: use webhook-payment-idempotency-review.
- Tenant isolation in authorization decisions: use multitenant-saas-isolation-review.
- Secrets in infrastructure files: use iac-secrets-review.
- Penetration testing of a live login flow: the review is file-only and sends no requests.

## Agent Review Flow

1. **Identify Role and Flow**: Determine whether the target files implement an OAuth2 **client**, a resource server **API**, or an authorization **provider**, and identify the active grant flow (Authorization Code + PKCE, Client Credentials).
2. **Run Lite Static Scanner**: Execute `sh skill/oauth-oidc-review/scripts/scan-lite.sh <path>` on the user's code and configuration files (no compilation required).
3. **Map Findings to Flow**: Correlate scanner output (`SK041-R03`, `SK041-R05`, `SK041-R06`) and manual checklist items (`references/flow-checklist.md`) to each step of the authentication lifecycle.
4. **Inspect JWT Validation Line by Line**: Verify signature enforcement, pinned algorithms, and `iss`, `aud`, and `exp` claim checks.
5. **Propose Concrete Fixes**: Provide minimal code and configuration remediations.
6. **Audit Token Storage and Logging**: Confirm tokens are kept out of `localStorage`, URLs, and logs.
7. **Deliver Severity Report**: Present findings ordered by file and line number.

## Running the Lite Scanner Script

```sh
sh skill/oauth-oidc-review/scripts/scan-lite.sh path/to/code
```

- Prints findings as `file:line: RULE message`.
- Exit codes: `0` (no findings), `1` (findings detected), `2` (usage or file read error).
