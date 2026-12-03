export function persistTokenUnsafe(token: string): void {
  localStorage.setItem("access_token", token);
}
