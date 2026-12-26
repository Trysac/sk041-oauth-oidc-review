# oauth-oidc-review

Review OAuth2/OIDC implementations in code and config: PKCE, state/nonce, JWT validation, redirect URI matching, token storage and scopes. Provider-neutral; works on files only.

## Install

```bash
go install github.com/Trysac/sk041-oauth-oidc-review/cmd/oauth-oidc-review@latest
```

## Use it in an agent

The skill is the folder `skill/oauth-oidc-review/`. Copy it to where your agent looks for skills; for Claude Code:

```sh
git clone --depth 1 https://github.com/Trysac/sk041-oauth-oidc-review.git
mkdir -p ~/.claude/skills
cp -r sk041-oauth-oidc-review/skill/oauth-oidc-review ~/.claude/skills/
```

Start a new session and ask for the task ("Review this OIDC login flow.") or call it by name: `/oauth-oidc-review`.

## Usage

Run the CLI against a file or directory with optional `--role` (`client|api|provider|auto`) and `--format` (`json|md`) flags:

```bash
oauth-oidc-review check ./auth.ts --role client --format md
```

Programmatic Go usage:

```go
import "github.com/Trysac/sk041-oauth-oidc-review/pkg/oauthoidcreview"

findings := oauthoidcreview.AnalyzeContent("auth.ts", `localStorage.setItem("access_token", tok);`, oauthoidcreview.RoleClient)
fmt.Println(findings[0].RuleID, findings[0].Role)
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed with zero findings. |
| `1` | Scan completed and reported one or more error findings. |
| `2` | Usage error, invalid flag value, or unreadable target path. |

## Security

See [docs/SECURITY.md](docs/SECURITY.md).