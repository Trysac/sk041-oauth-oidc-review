# Testing

## Structure

Tests are located in `oauthoidcreview_test.go` and utilize the `testing` package. The suite covers:

- **Positive and Negative Cases**: Each rule (SK041-R01 through SK041-R08) has at least one positive fixture (triggering the rule) and one negative fixture (clean code).
- **API Coverage**: Exercises `AnalyzeContent` with various inputs to ensure expected return values and error handling.
- **CLI Conformance**: Runs the `main` package against `testdata/` fixtures to verify exit codes (0, 1, 2) and output formatting.

## Fixtures

Fixtures are stored in `testdata/`. To avoid interference with development tools, files like `package.json` are stored as `package.json.txt` and copied to a temporary directory before test execution.