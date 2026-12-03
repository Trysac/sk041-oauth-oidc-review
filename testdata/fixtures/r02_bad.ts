export function buildAuthRequest(code_challenge: string): Record<string, string> {
  return {
    response_type: "code",
    client_id: "spa-app",
    redirect_uri: "https://app.example.com/cb",
    code_challenge: code_challenge,
    code_challenge_method: "S256",
    state: ""
  };
}
