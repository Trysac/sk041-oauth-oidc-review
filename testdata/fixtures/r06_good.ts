let memoryToken: string | null = null;
export function persistTokenSafe(token: string): void {
  memoryToken = token;
}
