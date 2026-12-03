# Project record

## Objective

Review OAuth2/OIDC implementations in code and configuration, covering PKCE, state/nonce, JWT validation, redirect URI matching, token storage, and scopes. The tool is provider-neutral and operates on files only.

## Scope

- In scope: Automated scanning for rules SK041-R01 through SK041-R08 in code and configuration files. Public Go API via `AnalyzeContent` and CLI access. Support for JSON and Markdown report formats.
- Out of scope: Interacting with real OAuth2/OIDC providers, reviewing SAML implementations, or configuring an Identity Provider (IdP).

## Effort metrics

| Metric | Value |
|---|---|
| Tokens (input / output) | 1528644 / 29340 |
| Hours (human) | pending measurement |
| Cost (USD) | 0.9470 |

## Factory run sk041 (measured from API usage)

| Date (UTC) | Phase | Model | Batch | Input | Output | Cache write | Cache read | Cost (USD) |
|---|---|---|---|---|---|---|---|---|
| 2026-12-03 | generation | google/gemini-4-argon | yes | 6649 | 24557 | 0 | 0 | 0.5177 |
| 2026-12-03 | fix-1 | google/gemini-3.8-flash | no | 131184 | 1605 | 0 | 542441 | 0.1451 |
| 2026-12-03 | fix-2 | google/gemini-3.8-flash | no | 64129 | 816 | 0 | 196740 | 0.0659 |
| 2026-12-03 | audit | google/gemini-3.8-flash | no | 112481 | 695 | 0 | 334675 | 0.1121 |
| 2026-12-03 | threat-model | google/gemini-3.8-flash | no | 134661 | 573 | 0 | 0 | 0.1031 |
| 2026-12-03 | docs | google/gemini-3.1-flash-lite | no | 5684 | 1094 | 0 | 0 | 0.0031 |

Total: $0.9470. Prices: vertex line, as measured by its adapter. Providers serve the current version of each model id, so the date tells which version answered; versions, launch stages and price sources per line are in the factory's model register (docs/MODELS.md).
