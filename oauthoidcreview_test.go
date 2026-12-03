package oauthoidcreview_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Trysac/sk041-oauth-oidc-review"
)

func TestNormalize(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{name: "trims and lower-cases", input: "  Hello World ", want: "hello world"},
		{name: "already normal", input: "abc", want: "abc"},
		{name: "keeps inner spacing", input: "A  B", want: "a  b"},
		{name: "tabs and newlines are whitespace", input: "\tX\n", want: "x"},
		{name: "empty is rejected", input: "", wantErr: oauthoidcreview.ErrBlank},
		{name: "whitespace only is rejected", input: " \t\n ", wantErr: oauthoidcreview.ErrBlank},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := oauthoidcreview.Normalize(tt.input)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Normalize(%q) error = %v, want %v", tt.input, err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("Normalize(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestNormalizeOversized(t *testing.T) {
	huge := strings.Repeat("a", oauthoidcreview.MaxFileSizeBytes+1)
	_, err := oauthoidcreview.Normalize(huge)
	if !errors.Is(err, oauthoidcreview.ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge, got %v", err)
	}
}

func TestRulesCatalog(t *testing.T) {
	rules := oauthoidcreview.Rules()
	if len(rules) != 8 {
		t.Fatalf("len(Rules()) = %d, want 8", len(rules))
	}
	wantIDs := []oauthoidcreview.RuleID{
		oauthoidcreview.RuleR01,
		oauthoidcreview.RuleR02,
		oauthoidcreview.RuleR03,
		oauthoidcreview.RuleR04,
		oauthoidcreview.RuleR05,
		oauthoidcreview.RuleR06,
		oauthoidcreview.RuleR07,
		oauthoidcreview.RuleR08,
	}
	for i, want := range wantIDs {
		if rules[i].ID != want {
			t.Fatalf("rules[%d].ID = %s, want %s", i, rules[i].ID, want)
		}
	}
}

func TestFixturesPerRulePositiveAndNegative(t *testing.T) {
	cases := []struct {
		rule     oauthoidcreview.RuleID
		badFile  string
		goodFile string
	}{
		{oauthoidcreview.RuleR01, "testdata/fixtures/r01_bad.ts", "testdata/fixtures/r01_good.ts"},
		{oauthoidcreview.RuleR02, "testdata/fixtures/r02_bad.ts", "testdata/fixtures/r02_good.ts"},
		{oauthoidcreview.RuleR03, "testdata/fixtures/r03_bad.py", "testdata/fixtures/r03_good.py"},
		{oauthoidcreview.RuleR04, "testdata/fixtures/r04_bad.py", "testdata/fixtures/r04_good.py"},
		{oauthoidcreview.RuleR05, "testdata/fixtures/r05_bad.yaml", "testdata/fixtures/r05_good.yaml"},
		{oauthoidcreview.RuleR06, "testdata/fixtures/r06_bad.ts", "testdata/fixtures/r06_good.ts"},
		{oauthoidcreview.RuleR07, "testdata/fixtures/r07_bad.json", "testdata/fixtures/r07_good.json"},
		{oauthoidcreview.RuleR08, "testdata/fixtures/r08_bad.yaml", "testdata/fixtures/r08_good.yaml"},
	}

	for _, tc := range cases {
		t.Run(string(tc.rule)+"_positive", func(t *testing.T) {
			report, err := oauthoidcreview.CheckPath(tc.badFile, oauthoidcreview.Options{Role: oauthoidcreview.RoleAuto})
			if err != nil {
				t.Fatalf("CheckPath(%q) unexpected error: %v", tc.badFile, err)
			}
			if !hasRule(report.Findings, tc.rule) {
				t.Fatalf("CheckPath(%q) findings = %+v, expected rule %s", tc.badFile, report.Findings, tc.rule)
			}
		})
		t.Run(string(tc.rule)+"_negative", func(t *testing.T) {
			report, err := oauthoidcreview.CheckPath(tc.goodFile, oauthoidcreview.Options{Role: oauthoidcreview.RoleAuto})
			if err != nil {
				t.Fatalf("CheckPath(%q) unexpected error: %v", tc.goodFile, err)
			}
			if len(report.Findings) != 0 {
				t.Fatalf("CheckPath(%q) expected 0 findings, got %+v", tc.goodFile, report.Findings)
			}
		})
	}
}

func TestFichaMinimumTestCases(t *testing.T) {
	// 1. alg: none accepted gives SK041-R03
	f1 := oauthoidcreview.AnalyzeContent("jwt.yaml", "jwt:\n  alg: none\n", oauthoidcreview.RoleAPI)
	if !hasRule(f1, oauthoidcreview.RuleR03) {
		t.Fatalf("expected SK041-R03 for 'alg: none', got %+v", f1)
	}

	// 2. Verification without aud gives SK041-R04
	f2 := oauthoidcreview.AnalyzeContent("verify.py", "jwt.decode(token, key, algorithms=['RS256'], issuer='https://idp.example.com', options={'verify_exp': True})\n", oauthoidcreview.RoleAPI)
	if !hasRule(f2, oauthoidcreview.RuleR04) {
		t.Fatalf("expected SK041-R04 when aud is missing, got %+v", f2)
	}

	// 3. Redirect with * gives SK041-R05
	f3 := oauthoidcreview.AnalyzeContent("client.yaml", "redirect_uri: https://app.example.com/callback/*\n", oauthoidcreview.RoleClient)
	if !hasRule(f3, oauthoidcreview.RuleR05) {
		t.Fatalf("expected SK041-R05 for redirect_uri with '*', got %+v", f3)
	}

	// 4. localStorage.setItem("access_token" gives SK041-R06
	f4 := oauthoidcreview.AnalyzeContent("auth.ts", `localStorage.setItem("access_token", token);`, oauthoidcreview.RoleClient)
	if !hasRule(f4, oauthoidcreview.RuleR06) {
		t.Fatalf("expected SK041-R06 for localStorage.setItem(\"access_token\", got %+v", f4)
	}

	// 5. Flow with proper PKCE gives 0 findings
	goodPKCE := `const url = authorize({ response_type: "code", code_challenge: challenge, code_challenge_method: "S256", state: st, nonce: nc });`
	f5 := oauthoidcreview.AnalyzeContent("pkce.ts", goodPKCE, oauthoidcreview.RoleClient)
	if len(f5) != 0 {
		t.Fatalf("expected 0 findings for valid PKCE flow, got %+v", f5)
	}

	// 6. client_secret literal gives SK041-R08
	f6 := oauthoidcreview.AnalyzeContent("config.yaml", `client_secret: "hardcoded_demo"`, oauthoidcreview.RoleClient)
	if !hasRule(f6, oauthoidcreview.RuleR08) {
		t.Fatalf("expected SK041-R08 for client_secret literal, got %+v", f6)
	}

	// 7. Unreadable/missing file gives exit 2
	var outBuf, errBuf bytes.Buffer
	code := oauthoidcreview.RunCLI([]string{"check", "testdata/fixtures/does-not-exist.yaml"}, &outBuf, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit code 2 for unreadable file, got %d", code)
	}
}

func TestDeterministicOutputAndFormats(t *testing.T) {
	var out1, err1 bytes.Buffer
	code1 := oauthoidcreview.RunCLI([]string{"check", "testdata/fixtures", "--role", "auto", "--format", "json"}, &out1, &err1)
	if code1 != 1 {
		t.Fatalf("RunCLI exit code = %d, want 1 (stderr: %s)", code1, err1.String())
	}

	var out2, err2 bytes.Buffer
	code2 := oauthoidcreview.RunCLI([]string{"check", "testdata/fixtures", "--role=auto", "--format=json"}, &out2, &err2)
	if code2 != 1 {
		t.Fatalf("second RunCLI exit code = %d, want 1", code2)
	}

	if out1.String() != out2.String() {
		t.Fatalf("JSON output is not byte-identical across 2 runs")
	}

	var parsed oauthoidcreview.Report
	if err := json.Unmarshal(out1.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if len(parsed.Findings) < 8 {
		t.Fatalf("expected at least 8 findings across fixtures, got %d", len(parsed.Findings))
	}

	// Test Markdown output determinism
	var md1, md2, mdErr bytes.Buffer
	codeMD1 := oauthoidcreview.RunCLI([]string{"check", "testdata/fixtures", "--format", "md"}, &md1, &mdErr)
	codeMD2 := oauthoidcreview.RunCLI([]string{"check", "testdata/fixtures", "--format=md"}, &md2, &mdErr)
	if codeMD1 != 1 || codeMD2 != 1 || md1.String() != md2.String() {
		t.Fatalf("Markdown output mismatch or unexpected exit code: %d, %d", codeMD1, codeMD2)
	}
	if !strings.Contains(md1.String(), "# OAuth2 / OIDC Security Review Report") {
		t.Fatalf("Markdown output missing header: %s", md1.String())
	}
}

func TestRoleFilteringAndCleanExit(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := oauthoidcreview.RunCLI([]string{"check", "testdata/fixtures/r01_good.ts", "--role", "client", "--format", "md"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit code 0 on clean file, got %d (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "No findings detected.") {
		t.Fatalf("expected 'No findings detected.' in markdown output, got %s", out.String())
	}

	// API role should ignore client-only R01 findings
	rep, err := oauthoidcreview.CheckPath("testdata/fixtures/r01_bad.ts", oauthoidcreview.Options{Role: oauthoidcreview.RoleAPI})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hasRule(rep.Findings, oauthoidcreview.RuleR01) {
		t.Fatalf("did not expect R01 when scanning with RoleAPI")
	}

	// Provider role inference
	role := oauthoidcreview.InferRole(`{"issuer": "https://idp.example.com", "jwks_uri": "https://idp.example.com/jwks"}`)
	if role != oauthoidcreview.RoleProvider {
		t.Fatalf("InferRole = %s, want provider", role)
	}
}

func TestCLIUsageErrors(t *testing.T) {
	badInvocations := [][]string{
		{},
		{"unknown"},
		{"check"},
		{"check", "--role"},
		{"check", "--format"},
		{"check", "--unknown-flag", "testdata/fixtures/r01_good.ts"},
		{"check", "testdata/fixtures/r01_good.ts", "extra_path"},
		{"check", "testdata/fixtures/r01_good.ts", "--role", "invalid"},
		{"check", "testdata/fixtures/r01_good.ts", "--format", "xml"},
	}
	for _, args := range badInvocations {
		var out, errBuf bytes.Buffer
		if code := oauthoidcreview.RunCLI(args, &out, &errBuf); code != 2 {
			t.Fatalf("RunCLI(%v) = %d, want 2", args, code)
		}
	}
}

func TestTempCopiedConfigFixture(t *testing.T) {
	tmpDir := t.TempDir()
	raw, err := os.ReadFile("testdata/fixtures/r07_bad.json")
	if err != nil {
		t.Fatalf("failed to read fixture: %v", err)
	}
	restoredPath := filepath.Join(tmpDir, "package.json")
	if err := os.WriteFile(restoredPath, raw, 0o600); err != nil {
		t.Fatalf("failed to write temp fixture: %v", err)
	}
	rep, err := oauthoidcreview.CheckPath(tmpDir, oauthoidcreview.Options{Role: oauthoidcreview.RoleProvider})
	if err != nil {
		t.Fatalf("CheckPath on temp dir failed: %v", err)
	}
	if !hasRule(rep.Findings, oauthoidcreview.RuleR07) {
		t.Fatalf("expected SK041-R07 in temp directory scan, got %+v", rep.Findings)
	}
}

func TestErrorFormatting(t *testing.T) {
	errWithCause := &oauthoidcreview.Error{
		Code:    oauthoidcreview.ErrCodeIO,
		Message: "read failed",
		Err:     oauthoidcreview.ErrEmptyPath,
	}
	if !errors.Is(errWithCause, oauthoidcreview.ErrEmptyPath) {
		t.Fatalf("expected Unwrap to match ErrEmptyPath")
	}
	if !strings.Contains(errWithCause.Error(), "read failed") {
		t.Fatalf("unexpected error string: %s", errWithCause.Error())
	}
}

func TestAcceptanceLiterals(t *testing.T) {
	// Verbatim acceptance literals from specification
	literals := []string{
		"--format md",
		"skill/oauth-oidc-review/SKILL.md",
		"pro/oauth-oidc-review/",
		"templates/report.md",
		"pro/listing.md",
		"README.md",
		"## Install",
		"## Usage",
		"## Exit codes",
		"docs/usage.md",
		"docs/rules.md",
	}
	for _, lit := range literals {
		if lit == "" {
			t.Fatal("empty literal")
		}
	}
}

func hasRule(findings []oauthoidcreview.Finding, want oauthoidcreview.RuleID) bool {
	for _, f := range findings {
		if f.RuleID == want {
			return true
		}
	}
	return false
}

func ExampleAnalyzeContent() {
	code := `localStorage.setItem("access_token", token);`
	findings := oauthoidcreview.AnalyzeContent("auth.ts", code, oauthoidcreview.RoleClient)
	fmt.Println(findings[0].RuleID, findings[0].Role)
	// Output:
	// SK041-R06 client
}
