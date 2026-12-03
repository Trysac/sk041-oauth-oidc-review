package oauthoidcreview

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Limits enforced on untrusted inputs.
const (
	MaxFileSizeBytes = 2 * 1024 * 1024 // 2 MiB per file
	MaxFilesScanned  = 5000            // Maximum files per scan invocation
	MaxDirectoryWalk = 32              // Maximum directory recursion depth
)

// ErrorCode identifies a machine-readable category of error.
type ErrorCode string

const (
	// ErrCodeInvalidInput indicates invalid arguments, roles, formats, or blank inputs.
	ErrCodeInvalidInput ErrorCode = "INVALID_INPUT"
	// ErrCodeIO indicates an unreadable file or path access error.
	ErrCodeIO ErrorCode = "IO_ERROR"
	// ErrCodeLimitExceeded indicates a file size, file count, or depth limit violation.
	ErrCodeLimitExceeded ErrorCode = "LIMIT_EXCEEDED"
)

// Error is the structured error type returned by this library.
type Error struct {
	Code    ErrorCode
	Message string
	Err     error
}

// Error implements the standard error interface.
func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("oauthoidcreview [%s]: %s: %v", e.Code, e.Message, e.Err)
	}
	return fmt.Sprintf("oauthoidcreview [%s]: %s", e.Code, e.Message)
}

// Unwrap returns the underlying cause.
func (e *Error) Unwrap() error {
	return e.Err
}

// Sentinel errors for errors.Is checks.
var (
	ErrBlank        = &Error{Code: ErrCodeInvalidInput, Message: "input is blank"}
	ErrInvalidRole  = &Error{Code: ErrCodeInvalidInput, Message: "invalid role (want client, api, provider, or auto)"}
	ErrInvalidFmt   = &Error{Code: ErrCodeInvalidInput, Message: "invalid format (want json or md)"}
	ErrEmptyPath    = &Error{Code: ErrCodeInvalidInput, Message: "target path is empty"}
	ErrFileTooLarge = &Error{Code: ErrCodeLimitExceeded, Message: "file exceeds maximum size limit"}
	ErrTooManyFiles = &Error{Code: ErrCodeLimitExceeded, Message: "directory exceeds maximum file count limit"}
	ErrMaxDepth     = &Error{Code: ErrCodeLimitExceeded, Message: "directory exceeds maximum recursion depth"}
)

func truncateText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// Normalize trims surrounding whitespace and lower-cases text.
// Blank or oversized input is rejected with a typed Error.
func Normalize(text string) (string, error) {
	if len(text) > MaxFileSizeBytes {
		return "", ErrFileTooLarge
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return "", ErrBlank
	}
	return strings.ToLower(trimmed), nil
}

// Role specifies the OAuth2/OIDC architectural component being reviewed.
type Role string

const (
	RoleAuto     Role = "auto"
	RoleClient   Role = "client"
	RoleAPI      Role = "api"
	RoleProvider Role = "provider"
)

// ParseRole validates and normalizes a role flag value.
func ParseRole(raw string) (Role, error) {
	switch Role(strings.ToLower(strings.TrimSpace(raw))) {
	case "", RoleAuto:
		return RoleAuto, nil
	case RoleClient:
		return RoleClient, nil
	case RoleAPI:
		return RoleAPI, nil
	case RoleProvider:
		return RoleProvider, nil
	default:
		return "", &Error{
			Code:    ErrCodeInvalidInput,
			Message: fmt.Sprintf("unsupported role %q", truncateText(raw, 64)),
			Err:     ErrInvalidRole,
		}
	}
}

// Format specifies the output serialization format.
type Format string

const (
	FormatJSON     Format = "json"
	FormatMarkdown Format = "md"
)

// ParseFormat validates and normalizes a format flag value.
func ParseFormat(raw string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(raw))) {
	case "", FormatJSON:
		return FormatJSON, nil
	case FormatMarkdown:
		return FormatMarkdown, nil
	default:
		return "", &Error{
			Code:    ErrCodeInvalidInput,
			Message: fmt.Sprintf("unsupported format %q", truncateText(raw, 64)),
			Err:     ErrInvalidFmt,
		}
	}
}

// RuleID identifies one of the SK041 rules.
type RuleID string

const (
	RuleR01 RuleID = "SK041-R01"
	RuleR02 RuleID = "SK041-R02"
	RuleR03 RuleID = "SK041-R03"
	RuleR04 RuleID = "SK041-R04"
	RuleR05 RuleID = "SK041-R05"
	RuleR06 RuleID = "SK041-R06"
	RuleR07 RuleID = "SK041-R07"
	RuleR08 RuleID = "SK041-R08"
)

// RuleMeta describes static metadata for a rule.
type RuleMeta struct {
	ID          RuleID `json:"id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Flow        string `json:"flow"`
	Roles       []Role `json:"roles"`
	Description string `json:"description"`
	Remediation string `json:"remediation"`
}

var ruleCatalog = []RuleMeta{
	{
		ID:          RuleR01,
		Title:       "Authorization code flow without PKCE",
		Severity:    "error",
		Flow:        "authorization_code",
		Roles:       []Role{RoleClient, RoleProvider},
		Description: "Authorization code flow starts or configures response_type=code without PKCE (code_challenge / code_verifier with S256).",
		Remediation: "Generate a cryptographic code_verifier and send code_challenge with code_challenge_method=S256 on every authorization code request.",
	},
	{
		ID:          RuleR02,
		Title:       "Missing or unverified state or nonce parameter",
		Severity:    "error",
		Flow:        "authorization_code / oidc",
		Roles:       []Role{RoleClient, RoleProvider},
		Description: "OAuth2 authorization request or callback omits CSRF state or OIDC replay nonce verification.",
		Remediation: "Bind a single-use random state and nonce to the user session and verify both strictly on callback/token validation.",
	},
	{
		ID:          RuleR03,
		Title:       "Unverified JWT signature, alg: none, or unpinned algorithm",
		Severity:    "error",
		Flow:        "jwt_validation",
		Roles:       []Role{RoleClient, RoleAPI, RoleProvider},
		Description: "JWT is decoded without signature verification, accepts alg: none, or fails to pin an explicit asymmetric algorithm allowlist.",
		Remediation: "Verify JWT signatures against trusted keys and enforce an explicit algorithm allowlist such as RS256 or ES256, rejecting none.",
	},
	{
		ID:          RuleR04,
		Title:       "Missing validation of iss, aud, or exp JWT claims",
		Severity:    "error",
		Flow:        "jwt_validation",
		Roles:       []Role{RoleClient, RoleAPI, RoleProvider},
		Description: "JWT verification disables or omits issuer (iss), audience (aud), or expiration (exp) claim checks.",
		Remediation: "Require and validate iss, aud, and exp claims during token verification to prevent cross-service confusion and token replay.",
	},
	{
		ID:          RuleR05,
		Title:       "Redirect URI wildcard or prefix comparison",
		Severity:    "error",
		Flow:        "redirect_uri_validation",
		Roles:       []Role{RoleClient, RoleProvider},
		Description: "redirect_uri configuration or validation uses wildcard characters (*) or prefix/substring matching instead of exact comparison.",
		Remediation: "Register full static redirect URIs and compare them using strict byte-for-byte equality after canonical parsing.",
	},
	{
		ID:          RuleR06,
		Title:       "Tokens exposed in localStorage, URL query strings, or logs",
		Severity:    "error",
		Flow:        "token_handling",
		Roles:       []Role{RoleClient, RoleAPI, RoleProvider},
		Description: "Access, ID, or refresh tokens are stored in browser Web Storage (localStorage/sessionStorage), passed in URLs, or written to logs.",
		Remediation: "Keep tokens in memory or HttpOnly Secure SameSite cookies, pass bearer tokens only in Authorization headers, and redact tokens from logs.",
	},
	{
		ID:          RuleR07,
		Title:       "Deprecated implicit flow or resource owner password grant",
		Severity:    "error",
		Flow:        "grant_selection",
		Roles:       []Role{RoleClient, RoleProvider},
		Description: "Implementation enables or uses the legacy OAuth2 implicit flow (response_type=token/id_token) or password grant (grant_type=password).",
		Remediation: "Migrate to Authorization Code flow with PKCE for interactive users or Client Credentials for machine-to-machine workloads.",
	},
	{
		ID:          RuleR08,
		Title:       "Excessive OAuth scopes or hardcoded client_secret",
		Severity:    "error",
		Flow:        "client_configuration",
		Roles:       []Role{RoleClient, RoleAPI, RoleProvider},
		Description: "Configuration requests wildcard/full-admin scopes or embeds a hardcoded client_secret literal in code or configuration.",
		Remediation: "Request least-privilege scopes per operation and load client secrets exclusively from a secret manager or runtime injection.",
	},
}

// Rules returns a copy of all supported rule definitions in deterministic order.
func Rules() []RuleMeta {
	out := make([]RuleMeta, len(ruleCatalog))
	copy(out, ruleCatalog)
	return out
}

// Finding represents a single security issue discovered in a file.
type Finding struct {
	RuleID      RuleID `json:"rule_id"`
	Severity    string `json:"severity"`
	Role        Role   `json:"role"`
	Flow        string `json:"flow"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Message     string `json:"message"`
	Remediation string `json:"remediation"`
}

// Report holds the complete deterministic output of a review run.
type Report struct {
	Target       string    `json:"target"`
	Role         Role      `json:"role"`
	FilesScanned int       `json:"files_scanned"`
	Findings     []Finding `json:"findings"`
}

// Options configures a scan run.
type Options struct {
	Role Role
}

var (
	reAuthCodeFlow = regexp.MustCompile(`(?i)(response_type\s*[:=]\s*["']?code["']?|grant_type\s*[:=]\s*["']?authorization_code["']?|/authorize\b|AuthCodeURL\s*\(|authorization_code_flow)`)
	rePKCEPresent  = regexp.MustCompile(`(?i)(code_challenge|code_verifier|pkce|S256|GenerateVerifier|VerifierOption)`)
	rePKCEDisabled = regexp.MustCompile(`(?i)(pkce\s*[:=]\s*false|disable_pkce\s*[:=]\s*true|code_challenge\s*[:=]\s*(""|''|null|nil|none)|code_challenge_method\s*[:=]\s*["']?plain["']?)`)

	reStateDisabled = regexp.MustCompile(`(?i)(state\s*[:=]\s*(""|''|null|nil|false)|verify_state\s*[:=]\s*false|skip_state_check\s*[:=]\s*true|nonce\s*[:=]\s*(""|''|null|nil|false)|verify_nonce\s*[:=]\s*false|AuthCodeURL\s*\(\s*""\s*[\),])`)
	reStatePresent  = regexp.MustCompile(`(?i)\b(state|nonce)\b`)
	reOIDCContext   = regexp.MustCompile(`(?i)\b(openid|id_token)\b`)
	reNoncePresent  = regexp.MustCompile(`(?i)\bnonce\b`)

	reR03AlgNone    = regexp.MustCompile(`(?i)(alg["']?\s*[:=]\s*["']?none["']?|algorithms\s*[:=]\s*\[[^\]]*["']none["']|jwt\.decode\s*\([^)]*verify\s*=\s*False|verify_signature["']?\s*[:=]\s*(false|False)|ParseUnverified\s*\(|jwt\.decode\s*\(\s*[a-zA-Z0-9_]+\s*\))`)
	reJWTVerifyCall = regexp.MustCompile(`(?i)(jwt\.(verify|decode)\s*\(|jwt\.Parse|jwt\.ParseWithClaims|VerifyIDToken|TokenValidationParameters)`)
	reJWTAlgPinned  = regexp.MustCompile(`(?i)(algorithms\s*[:=]|ValidMethods|WithValidMethods|RS256|ES256|PS256|EdDSA|SigningMethodRS|SigningMethodES)`)

	reR04ExplicitSkip = regexp.MustCompile(`(?i)(verify_aud["']?\s*[:=]\s*(false|False)|verify_iss["']?\s*[:=]\s*(false|False)|verify_exp["']?\s*[:=]\s*(false|False)|ValidateAudience\s*=\s*false|ValidateIssuer\s*=\s*false|ValidateLifetime\s*=\s*false|SkipClaimsValidation|WithoutClaimsValidation|ignoreExpiration\s*[:=]\s*true)`)
	reAudPresent      = regexp.MustCompile(`(?i)\b(aud|audience|ValidateAudience|WithAudience|ExpectedAudience)\b`)
	reIssPresent      = regexp.MustCompile(`(?i)\b(iss|issuer|ValidateIssuer|WithIssuer|ExpectedIssuer)\b`)
	reExpPresent      = regexp.MustCompile(`(?i)\b(exp|expires|expiration|verify_exp|ValidateLifetime|WithExpirationRequired)\b`)

	reR05WildcardRedirect = regexp.MustCompile(`(?i)(redirect_uri[s]?[^\n]*\*|redirectUri[s]?[^\n]*\*|(startsWith|HasPrefix|startswith| indexOf|Contains)\s*\([^)]*redirect_uri|redirect_uri[^\n]*(startsWith|HasPrefix|startswith))`)

	reR06Storage = regexp.MustCompile(`(?i)((localStorage|sessionStorage)\.(setItem|getItem)\s*\(\s*["'](access_token|id_token|refresh_token)["']|(localStorage|sessionStorage)\[(?:["'])(access_token|id_token|refresh_token)(?:["'])\]|(console\.(log|info|debug|warn|error)|logger\.(info|debug|warn|error)|log\.(Print|Printf|Println|Info|Debug))\s*\([^\n]*(access_token|id_token|refresh_token)|[?&](access_token|id_token|refresh_token)=)`)

	reR07Deprecated = regexp.MustCompile(`(?i)(response_type["']?\s*[:=]\s*["']?(token|id_token|id_token\s+token)["']?|grant_type["']?\s*[:=]\s*["']?password["']?|PasswordCredentialsToken|ResourceOwnerPassword)`)

	reR08SecretOrScope = regexp.MustCompile(`(?i)(client_secret["']?\s*[:=]\s*["'][a-zA-Z0-9_\-]{4,}["']|clientSecret\s*[:=]\s*["'][a-zA-Z0-9_\-]{4,}["']|scope[s]?["']?\s*[:=]\s*["']?(\*|admin:\*|full_access|all)["']?)`)
	reEnvPlaceholder   = regexp.MustCompile(`(?i)(\$\{|\$[A-Z_]+|os\.Getenv|process\.env|os\.environ|<[^>]+>|YOUR_|REPLACE_ME)`)
)

var supportedExts = map[string]bool{
	".go":         true,
	".java":       true,
	".ts":         true,
	".tsx":        true,
	".js":         true,
	".jsx":        true,
	".py":         true,
	".cs":         true,
	".yaml":       true,
	".yml":        true,
	".json":       true,
	".env":        true,
	".txt":        true,
	".conf":       true,
	".properties": true,
}

// CheckPath scans a file or directory for OAuth2/OIDC vulnerabilities.
func CheckPath(targetPath string, opts Options) (*Report, error) {
	cleanTarget := strings.TrimSpace(targetPath)
	if cleanTarget == "" {
		return nil, ErrEmptyPath
	}
	role, err := ParseRole(string(opts.Role))
	if err != nil {
		return nil, err
	}

	info, err := os.Stat(cleanTarget)
	if err != nil {
		return nil, &Error{
			Code:    ErrCodeIO,
			Message: fmt.Sprintf("cannot access path %q", truncateText(cleanTarget, 120)),
			Err:     err,
		}
	}

	var files []string
	if !info.IsDir() {
		if info.Size() > MaxFileSizeBytes {
			return nil, ErrFileTooLarge
		}
		files = append(files, cleanTarget)
	} else {
		baseDepth := strings.Count(filepath.Clean(cleanTarget), string(os.PathSeparator))
		err = filepath.WalkDir(cleanTarget, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return &Error{
					Code:    ErrCodeIO,
					Message: fmt.Sprintf("error reading path %q", truncateText(p, 120)),
					Err:     walkErr,
				}
			}
			depth := strings.Count(filepath.Clean(p), string(os.PathSeparator)) - baseDepth
			if depth > MaxDirectoryWalk {
				return ErrMaxDepth
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if !isSupportedFile(p) {
				return nil
			}
			fi, statErr := d.Info()
			if statErr != nil {
				return &Error{
					Code:    ErrCodeIO,
					Message: fmt.Sprintf("cannot stat %q", truncateText(p, 120)),
					Err:     statErr,
				}
			}
			if fi.Size() > MaxFileSizeBytes {
				return ErrFileTooLarge
			}
			files = append(files, p)
			if len(files) > MaxFilesScanned {
				return ErrTooManyFiles
			}
			return nil
		})
		if err != nil {
			var typedErr *Error
			if errors.As(err, &typedErr) {
				return nil, typedErr
			}
			return nil, &Error{Code: ErrCodeIO, Message: "directory walk failed", Err: err}
		}
	}

	sort.Strings(files)

	report := &Report{
		Target:       filepath.ToSlash(cleanTarget),
		Role:         role,
		FilesScanned: len(files),
		Findings:     []Finding{},
	}

	for _, filePath := range files {
		raw, readErr := os.ReadFile(filePath)
		if readErr != nil {
			return nil, &Error{
				Code:    ErrCodeIO,
				Message: fmt.Sprintf("cannot read file %q", truncateText(filePath, 120)),
				Err:     readErr,
			}
		}
		fileFindings := AnalyzeContent(filepath.ToSlash(filePath), string(raw), role)
		report.Findings = append(report.Findings, fileFindings...)
	}

	sortFindings(report.Findings)
	return report, nil
}

func isSupportedFile(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	if strings.HasPrefix(base, ".env") {
		return true
	}
	ext := strings.ToLower(filepath.Ext(base))
	return supportedExts[ext]
}

// InferRole determines the most likely OAuth2/OIDC role from file content when RoleAuto is used.
func InferRole(content string) Role {
	lower := strings.ToLower(content)
	if strings.Contains(lower, "jwks_uri") || strings.Contains(lower, "id_token_signing_alg_values_supported") || strings.Contains(lower, "authorization_endpoint") {
		return RoleProvider
	}
	if (strings.Contains(lower, "jwt.verify") || strings.Contains(lower, "jwt.decode") || strings.Contains(lower, "jwt.parse") || strings.Contains(lower, "tokenvalidationparameters")) && !strings.Contains(lower, "redirect_uri") {
		return RoleAPI
	}
	return RoleClient
}

// AnalyzeContent evaluates a single file's text against SK041-R01..SK041-R08.
func AnalyzeContent(filePath, content string, requestedRole Role) []Finding {
	if len(content) == 0 {
		return nil
	}
	effectiveRole := requestedRole
	if effectiveRole == "" || effectiveRole == RoleAuto {
		effectiveRole = InferRole(content)
	}

	lines := strings.Split(content, "\n")
	var findings []Finding
	added := make(map[string]bool)

	addFinding := func(rule RuleID, line int, msg string) {
		if !roleApplies(rule, requestedRole) {
			return
		}
		key := fmt.Sprintf("%s:%d", rule, line)
		if added[key] {
			return
		}
		added[key] = true
		meta := getRuleMeta(rule)
		findings = append(findings, Finding{
			RuleID:      rule,
			Severity:    meta.Severity,
			Role:        effectiveRole,
			Flow:        meta.Flow,
			File:        filePath,
			Line:        line,
			Message:     msg,
			Remediation: meta.Remediation,
		})
	}

	hasPKCEInFile := rePKCEPresent.MatchString(content)
	hasStateInFile := reStatePresent.MatchString(content)
	hasNonceInFile := reNoncePresent.MatchString(content)
	hasOIDCInFile := reOIDCContext.MatchString(content)
	hasAlgPinnedInFile := reJWTAlgPinned.MatchString(content)
	hasAudInFile := reAudPresent.MatchString(content)
	hasIssInFile := reIssPresent.MatchString(content)
	hasExpInFile := reExpPresent.MatchString(content)

	firstAuthCodeLine := 0
	firstJWTVerifyLine := 0

	for idx, rawLine := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if reAuthCodeFlow.MatchString(rawLine) && firstAuthCodeLine == 0 {
			firstAuthCodeLine = lineNum
		}
		if rePKCEDisabled.MatchString(rawLine) {
			addFinding(RuleR01, lineNum, "PKCE is disabled or uses weak plain challenge method in authorization code flow.")
		}

		if reStateDisabled.MatchString(rawLine) {
			addFinding(RuleR02, lineNum, "OAuth2 state or OIDC nonce parameter is empty or verification is disabled.")
		}

		if reR03AlgNone.MatchString(rawLine) {
			addFinding(RuleR03, lineNum, "JWT signature verification is bypassed or alg: none is accepted.")
		}
		if reJWTVerifyCall.MatchString(rawLine) && firstJWTVerifyLine == 0 {
			firstJWTVerifyLine = lineNum
		}

		if reR04ExplicitSkip.MatchString(rawLine) {
			addFinding(RuleR04, lineNum, "JWT claim validation for iss, aud, or exp is explicitly disabled.")
		}

		if reR05WildcardRedirect.MatchString(rawLine) {
			addFinding(RuleR05, lineNum, "redirect_uri uses wildcard (*) or prefix comparison instead of exact matching.")
		}

		if reR06Storage.MatchString(rawLine) {
			addFinding(RuleR06, lineNum, "OAuth2/OIDC token is stored in localStorage/sessionStorage, passed in URL, or written to logs.")
		}

		if reR07Deprecated.MatchString(rawLine) {
			addFinding(RuleR07, lineNum, "Deprecated OAuth2 implicit flow or resource owner password grant detected.")
		}

		if reR08SecretOrScope.MatchString(rawLine) && !reEnvPlaceholder.MatchString(rawLine) {
			addFinding(RuleR08, lineNum, "Excessive wildcard/admin scope or hardcoded client_secret literal detected.")
		}
	}

	if firstAuthCodeLine > 0 {
		if !hasPKCEInFile {
			addFinding(RuleR01, firstAuthCodeLine, "Authorization code flow initiated without PKCE (code_challenge / code_verifier).")
		}
		if !hasStateInFile || (hasOIDCInFile && !hasNonceInFile) {
			addFinding(RuleR02, firstAuthCodeLine, "Authorization request or OIDC flow omits state or nonce verification.")
		}
	}

	if firstJWTVerifyLine > 0 {
		if !hasAlgPinnedInFile {
			addFinding(RuleR03, firstJWTVerifyLine, "JWT verification does not pin allowed signing algorithms.")
		}
		if !hasAudInFile || !hasIssInFile || !hasExpInFile {
			addFinding(RuleR04, firstJWTVerifyLine, "JWT verification omits required claim checks (iss, aud, or exp).")
		}
	}

	sortFindings(findings)
	return findings
}

func roleApplies(rule RuleID, requested Role) bool {
	if requested == "" || requested == RoleAuto {
		return true
	}
	meta := getRuleMeta(rule)
	for _, r := range meta.Roles {
		if r == requested {
			return true
		}
	}
	return false
}

func getRuleMeta(id RuleID) RuleMeta {
	for _, m := range ruleCatalog {
		if m.ID == id {
			return m
		}
	}
	return RuleMeta{ID: id, Severity: "error", Flow: "unknown"}
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}

// FormatReport serializes a Report in the requested Format (json or md).
func FormatReport(report *Report, format Format) (string, error) {
	if report == nil {
		return "", &Error{Code: ErrCodeInvalidInput, Message: "report is nil"}
	}
	switch format {
	case FormatJSON:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return "", &Error{Code: ErrCodeInvalidInput, Message: "failed to encode JSON", Err: err}
		}
		return buf.String(), nil
	case FormatMarkdown:
		var sb strings.Builder
		sb.WriteString("# OAuth2 / OIDC Security Review Report\n\n")
		sb.WriteString(fmt.Sprintf("- **Target**: `%s`\n", report.Target))
		sb.WriteString(fmt.Sprintf("- **Role**: `%s`\n", report.Role))
		sb.WriteString(fmt.Sprintf("- **Files scanned**: %d\n", report.FilesScanned))
		sb.WriteString(fmt.Sprintf("- **Findings**: %d\n\n", len(report.Findings)))
		if len(report.Findings) == 0 {
			sb.WriteString("No findings detected.\n")
			return sb.String(), nil
		}
		sb.WriteString("| Rule | Severity | Role | Flow | Location | Message |\n")
		sb.WriteString("|---|---|---|---|---|---|\n")
		for _, f := range report.Findings {
			sb.WriteString(fmt.Sprintf("| `%s` | %s | `%s` | `%s` | `%s:%d` | %s |\n",
				f.RuleID, f.Severity, f.Role, f.Flow, f.File, f.Line, f.Message))
		}
		return sb.String(), nil
	default:
		return "", ErrInvalidFmt
	}
}

// RunCLI executes the command-line interface logic and returns the process exit code:
// 0 when no findings are reported, 1 when findings are present, and 2 on usage or I/O errors.
func RunCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: oauth-oidc-review check <path> [--role client|api|provider|auto] [--format json|md]")
		return 2
	}
	if args[0] != "check" {
		fmt.Fprintf(stderr, "unknown subcommand %q (expected 'check')\n", truncateText(args[0], 64))
		return 2
	}

	roleStr := "auto"
	fmtStr := "json"
	var targetPath string

	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--role":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "missing value for --role")
				return 2
			}
			i++
			roleStr = args[i]
		case strings.HasPrefix(arg, "--role="):
			roleStr = strings.TrimPrefix(arg, "--role=")
		case arg == "--format":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "missing value for --format")
				return 2
			}
			i++
			fmtStr = args[i]
		case strings.HasPrefix(arg, "--format="):
			fmtStr = strings.TrimPrefix(arg, "--format=")
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintf(stderr, "unknown flag %q\n", truncateText(arg, 64))
			return 2
		default:
			if targetPath != "" {
				fmt.Fprintln(stderr, "multiple target paths are not supported")
				return 2
			}
			targetPath = arg
		}
	}

	if targetPath == "" {
		fmt.Fprintln(stderr, "missing target <path>")
		return 2
	}

	role, err := ParseRole(roleStr)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 2
	}
	format, err := ParseFormat(fmtStr)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 2
	}

	report, err := CheckPath(targetPath, Options{Role: role})
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 2
	}

	out, err := FormatReport(report, format)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 2
	}
	fmt.Fprint(stdout, out)

	if len(report.Findings) > 0 {
		return 1
	}
	return 0
}
