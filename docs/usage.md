# CLI and Library Usage

## Command Syntax

```bash
oauth-oidc-review check <path> [--role client|api|provider|auto] [--format json|md]
```

## Flags

| Flag | Allowed Values | Default | Description |
|---|---|---|---|
| `--role` | `client`, `api`, `provider`, `auto` | `auto` | Filters rules and contextualizes findings by architectural role. |
| `--format` | `json`, `md` | `json` | Selects deterministic JSON or Markdown table output. |

## Exit Codes

- `0`: No findings were detected in the scanned path.
- `1`: One or more security findings (`SK041-R01` through `SK041-R08`) were found.
- `2`: Invalid subcommand, unknown flag, unsupported role/format, or unreadable file/directory.

## Supported File Extensions

When scanning a directory, `oauth-oidc-review` inspects `.go`, `.java`, `.ts`, `.tsx`, `.js`, `.jsx`, `.py`, `.cs`, `.yaml`, `.yml`, `.json`, `.env*`, `.txt`, `.conf`, and `.properties` files up to 2 MiB each.
