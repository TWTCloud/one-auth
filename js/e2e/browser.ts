import assert from 'node:assert/strict';

import { Oidc, readSettings } from '../src/index.ts';

export const ISSUER = 'http://localhost:8080/realms/one-auth';
export const CALLBACK = 'http://localhost:8787/callback';

/** The two clients of the realm in `e2e/keycloak`, with the secret it publishes for these tests. */
export function oidc(): Promise<Oidc> {
  const settings = readSettings({
    env: {
      AUTH_OIDC_PROVIDERS: 'keycloak, keycloak-userinfo',
      AUTH_OIDC_KEYCLOAK_ISSUER: ISSUER,
      AUTH_OIDC_KEYCLOAK_CLIENT_ID: 'one-auth',
      AUTH_OIDC_KEYCLOAK_CLIENT_SECRET: 'e2e-only-not-a-secret',
      AUTH_OIDC_KEYCLOAK_GROUPS_CLAIM: 'groups',
      AUTH_OIDC_KEYCLOAK_USERINFO_ISSUER: ISSUER,
      AUTH_OIDC_KEYCLOAK_USERINFO_CLIENT_ID: 'one-auth-userinfo',
      AUTH_OIDC_KEYCLOAK_USERINFO_CLIENT_SECRET: 'e2e-only-not-a-secret',
      AUTH_OIDC_KEYCLOAK_USERINFO_SCOPES: 'openid',
      AUTH_OIDC_KEYCLOAK_USERINFO_GROUPS_CLAIM: 'memberOf',
    },
  });
  return Oidc.create(settings.oidc);
}

/** A browser that keeps Keycloak's cookies, follows no redirection and fills in its login form. */
export class Browser {
  readonly #cookies = new Map<string, string>();

  async signIn(authorizationUrl: string, username: string, password: string): Promise<string> {
    const page = await this.#request(authorizationUrl);
    assert.equal(page.status, 200, 'Keycloak shows its login form');
    const action = formAction(await page.text());
    const response = await this.#request(action, {
      method: 'POST',
      body: new URLSearchParams({ username, password, credentialId: '' }),
    });
    return callbackQuery(response);
  }

  async singleSignOn(authorizationUrl: string): Promise<string> {
    return callbackQuery(await this.#request(authorizationUrl));
  }

  async #request(url: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers);
    if (this.#cookies.size > 0) {
      headers.set('cookie', [...this.#cookies].map(([name, value]) => `${name}=${value}`).join('; '));
    }
    const response = await fetch(url, { ...init, headers, redirect: 'manual' });
    for (const line of response.headers.getSetCookie()) {
      const [pair = '', ...attributes] = line.split(';');
      const name = pair.slice(0, pair.indexOf('=')).trim();
      const value = pair.slice(pair.indexOf('=') + 1).trim();
      const expired = attributes.some((attribute) => {
        const [key = '', setting = ''] = attribute.trim().split('=');
        return (
          (key.toLowerCase() === 'max-age' && Number(setting) <= 0) ||
          (key.toLowerCase() === 'expires' && Date.parse(setting) < Date.now())
        );
      });
      if (expired || value === '') this.#cookies.delete(name);
      else this.#cookies.set(name, value);
    }
    return response;
  }
}

function formAction(html: string): string {
  const action = html
    .split('action="')
    .slice(1)
    .map((rest) => rest.split('"')[0] ?? '')
    .find((candidate) => candidate.includes('/login-actions/authenticate'));
  assert.ok(action, "Keycloak's login form");
  return action.replaceAll('&amp;', '&');
}

async function callbackQuery(response: Response): Promise<string> {
  await response.body?.cancel();
  assert.equal(response.status, 302, 'Keycloak redirects to the callback');
  const location = response.headers.get('location') ?? '';
  assert.ok(location.startsWith(CALLBACK), `redirected to ${location}`);
  return new URL(location).search.slice(1);
}
