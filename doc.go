// Package oauthoidcreview provides a deterministic, offline static analyzer
// for OAuth2 and OpenID Connect (OIDC) implementations across code and
// configuration files.
//
// It evaluates eight provider-neutral security rules (SK041-R01 through
// SK041-R08) covering PKCE enforcement, state/nonce validation, JWT signature
// and claim checks, redirect URI matching, token storage/logging, deprecated
// grant types, and scope/secret hygiene.
package oauthoidcreview
