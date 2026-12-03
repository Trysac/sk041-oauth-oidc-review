export function startLogin(): string {
  const params = {
    response_type: "code",
    client_id: "web-spa-client",
    redirect_uri: "https://app.example.com/callback",
    state: "random_csrf_state_token",
    scope: "openid profile"
  };
  return "https://idp.example.com/authorize?" + new URLSearchParams(params).toString();
}
