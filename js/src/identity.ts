/** Who signed in, as the provider or the proxy proved it. */
export interface Identity {
  /** `iss` of the ID token, `https://github.com`, `proxy`, or the Cloudflare Access team domain. */
  issuer: string;
  subject: string;
  /** Trimmed and lowercased. */
  email?: string;
  emailVerified: boolean;
}

export function normalizeEmail(raw: string): string | undefined {
  const email = raw.trim().toLowerCase();
  return email === '' ? undefined : email;
}
