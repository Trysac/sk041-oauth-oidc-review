// Command oauth-oidc-review runs the OAuth2/OIDC static review analyzer.
package main

import (
	"os"

	"github.com/Trysac/sk041-oauth-oidc-review"
)

func main() {
	os.Exit(oauthoidcreview.RunCLI(os.Args[1:], os.Stdout, os.Stderr))
}
