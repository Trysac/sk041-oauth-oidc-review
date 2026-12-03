export function startLoginWithPKCE(code_challenge: string, state: string, nonce: string): string {
  const params = {
    response_type: "code",
    client_id: "web-spa-client",
    redirect_uri: "https://app.example.com/callback",
    code_challenge: code_challenge,
    code_challenge_method: "S256",
    state: state,
    nonce: nonce,
    scope: "openid profile"
  };
  return "https://idp.example.com/authorize?" + new URLSearchParams(params).toString();
}
