# Security Model

## Threat Model

`oauth-oidc-review` operates locally on source code and configuration files. It is designed to be deterministic and safe.

### Defended

- **Arbitrary Code Execution**: The tool reads files as text and performs static analysis; it never executes the code being scanned.
- **Network Exfiltration**: The tool contains no network clients; it performs no HTTP calls, DNS lookups, or other I/O to external systems.
- **Resource Exhaustion**: Scanning is bounded by `MaxFileSizeBytes` (2 MiB), `MaxFilesScanned` (5,000 files), and `MaxDirectoryWalk` (depth 32).

### Not Defended

- **Physical Access**: The tool does not protect against an attacker with physical access to the machine where the scan is running.
- **Malicious Inputs**: Files specifically crafted to bypass static analysis patterns (e.g., heavily obfuscated code) may produce false negatives.