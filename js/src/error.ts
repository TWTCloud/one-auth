export type ErrorCode =
  | 'settings'
  | 'unreachable'
  | 'status'
  | 'unreadable'
  | 'insecure_url'
  | 'issuer_mismatch'
  | 'unknown_provider'
  | 'invalid_redirect_url'
  | 'provider_mismatch'
  | 'login_expired'
  | 'state_mismatch'
  | 'malformed_callback'
  | 'denied'
  | 'token_refused'
  | 'invalid_id_token'
  | 'subject_mismatch'
  | 'invalid_groups'
  | 'reauthentication_unsupported'
  | 'reauthentication_not_proven'
  | 'wrong_account'
  | 'malformed_header'
  | 'invalid_access_token'
  | 'ceremony_expired'
  | 'invalid_credential';

/** The exchange with a provider that failed. */
export type Step = 'discovery' | 'keys' | 'token' | 'userinfo' | 'github_user' | 'github_emails';

export interface ErrorDetails {
  step?: Step;
  status?: number;
  /** The OAuth error code of `denied` and `token_refused`. */
  error?: string;
  /** Why a token or a credential was refused, or what went wrong on the way to the provider. */
  reason?: string;
  problem?: string;
  setting?: string;
}

const STEPS: Record<Step, string> = {
  discovery: 'reading the discovery document',
  keys: 'fetching the signing keys',
  token: 'exchanging the authorization code',
  userinfo: 'reading userinfo',
  github_user: 'reading the GitHub user',
  github_emails: 'reading the GitHub emails',
};

/**
 * The only error the package throws. Its message never holds a secret, a token, a code or an
 * email, so it can be logged as it is.
 */
export class OneAuthError extends Error {
  readonly code: ErrorCode;
  readonly step?: Step | undefined;
  readonly status?: number | undefined;
  readonly error?: string | undefined;
  readonly reason?: string | undefined;
  readonly problem?: string | undefined;
  readonly setting?: string | undefined;

  constructor(code: ErrorCode, details: ErrorDetails = {}) {
    super(describe(code, details));
    this.name = 'OneAuthError';
    this.code = code;
    this.step = details.step;
    this.status = details.status;
    this.error = details.error;
    this.reason = details.reason;
    this.problem = details.problem;
    this.setting = details.setting;
  }
}

function describe(code: ErrorCode, details: ErrorDetails): string {
  const step = details.step === undefined ? 'a request to the provider' : STEPS[details.step];
  switch (code) {
    case 'settings':
      return `setting \`${details.setting}\` ${details.problem}`;
    case 'unreachable':
      return `${step} failed: ${details.reason}`;
    case 'status':
      return `${step} failed with HTTP status ${details.status}`;
    case 'unreadable':
      return `${step} returned an unreadable response`;
    case 'insecure_url':
      return `${step} gave a URL that is not HTTPS`;
    case 'issuer_mismatch':
      return 'the provider answered for another issuer';
    case 'unknown_provider':
      return 'no provider is configured under this name';
    case 'invalid_redirect_url':
      return 'the callback URL must be HTTPS, or HTTP to the local machine';
    case 'provider_mismatch':
      return 'the callback is for another provider than the pending login';
    case 'login_expired':
      return 'the sign-in was started more than 10 minutes ago';
    case 'state_mismatch':
      return 'the callback does not match the pending login, started in another browser';
    case 'malformed_callback':
      return 'the callback is malformed';
    case 'denied':
      return `the provider refused the sign-in: ${details.error}`;
    case 'token_refused':
      return details.error === undefined
        ? 'the provider refused the authorization code'
        : `the provider refused the authorization code: ${details.error}`;
    case 'invalid_id_token':
      return `the ID token is invalid: ${details.reason}`;
    case 'subject_mismatch':
      return 'the userinfo endpoint answered about another subject';
    case 'invalid_groups':
      return "the provider's groups claim is not a list of strings, or is sent from another endpoint";
    case 'reauthentication_unsupported':
      return 'this provider cannot reauthenticate';
    case 'reauthentication_not_proven':
      return 'the provider did not prove a recent authentication';
    case 'wrong_account':
      return 'the provider authenticated another person than the one to reauthenticate';
    case 'malformed_header':
      return 'the proxy sent a duplicated or malformed identity header';
    case 'invalid_access_token':
      return `the Cloudflare Access token is invalid: ${details.reason}`;
    case 'ceremony_expired':
      return 'the security key or passkey was asked for more than 5 minutes ago';
    case 'invalid_credential':
      return `the security key or passkey was refused: ${details.reason}`;
  }
}
