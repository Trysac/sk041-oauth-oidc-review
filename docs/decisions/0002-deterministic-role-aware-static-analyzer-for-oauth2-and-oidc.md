# Deterministic Role-Aware Static Analyzer for OAuth2 and OIDC

Status: accepted (generated, pending human review)

## Context

Teams integrating OAuth2 and OpenID Connect across polyglot codebases and configurations need a provider-neutral static reviewer that detects PKCE, state/nonce, JWT verification, redirect URI, token storage, grant type, and secret/scope flaws offline without executing untrusted code.

## Decision

Implement a zero-dependency Go analyzer (package oauthoidcreview) and CLI (oauth-oidc-review) alongside self-contained POSIX awk/sh Lite and Pro skills. Enforce strict file size, count, and recursion limits, role-aware filtering (client, api, provider, auto), and deterministic sorting by file, line, and rule ID.

## Consequences

The CLI and skills run completely offline with zero external dependencies, produce byte-identical JSON and Markdown reports across runs, and satisfy both automated CI gates and interactive agent workflows.
