export function buildAuthRequestSafe(code_challenge: string, state: string, nonce: string): Record<string, string> {
  return {
    response_type: "code",
    client_id: "spa-app",
    redirect_uri: "https://app.example.com/cb",
    code_challenge: code_challenge,
    code_challenge_method: "S256",
    state: state,
    nonce: nonce
  };
}
