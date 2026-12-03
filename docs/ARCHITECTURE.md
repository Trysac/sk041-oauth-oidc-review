# Architecture

## Overview

`oauth-oidc-review` is structured as a deterministic, zero-dependency Go library (`package oauthoidcreview`) with a thin CLI entrypoint (`cmd/oauth-oidc-review/main.go`) and portable POSIX shell skills (`skill/oauth-oidc-review` for Lite and `pro/oauth-oidc-review` for Pro).

## Components

1. **Scanner Engine (`oauthoidcreview.go`)**: Enforces input bounds (`MaxFileSizeBytes`, `MaxFilesScanned`, `MaxDirectoryWalk`), infers or filters by architectural role (`client`, `api`, `provider`, `auto`), and evaluates `SK041-R01` through `SK041-R08`.
2. **Formatter (`FormatReport`)**: Produces byte-identical JSON or Markdown reports with stable sorting by `(File, Line, RuleID)`.
3. **CLI Runner (`RunCLI`)**: Parses `check <path> [--role ...] [--format ...]` and maps results to exit codes `0`, `1`, and `2`.
