import { timingSafeEqual } from 'node:crypto';

import { OneAuthError } from '../error.ts';

const MAX_ERROR_LENGTH = 64;

/** The query string the provider sends back to the callback URL, once checked. */
export interface Callback {
  code: string;
  iss?: string;
}

/**
 * Reads the callback's query string, with or without its leading `?`. A repeated parameter is
 * refused, then `state` is compared in constant time before anything else is believed.
 */
export function parseCallback(query: string, expectedState: string): Callback {
  const parameters = new Map<string, string>();
  for (const [name, value] of new URLSearchParams(query)) {
    if (parameters.has(name)) {
      throw new OneAuthError('malformed_callback');
    }
    parameters.set(name, value);
  }
  const state = parameters.get('state');
  if (state === undefined || !sameSecret(state, expectedState)) {
    throw new OneAuthError('state_mismatch');
  }
  const error = parameters.get('error');
  if (error !== undefined) {
    throw new OneAuthError('denied', { error: errorCode(error) });
  }
  const code = parameters.get('code');
  if (code === undefined || code === '') {
    throw new OneAuthError('malformed_callback');
  }
  const iss = parameters.get('iss');
  return iss === undefined ? { code } : { code, iss };
}

/** RFC 9207: `iss` must name the issuer when sent, and be sent when the provider announces it. */
export function checkIssuer(callback: Callback, issuer: string, required: boolean): void {
  if (callback.iss === undefined ? required : callback.iss !== issuer) {
    throw new OneAuthError('issuer_mismatch');
  }
}

/** Keeps only the characters of an OAuth error code, so that the provider's text never reaches a log. */
export function errorCode(raw: string): string {
  return [...raw]
    .filter((character) => /^[A-Za-z0-9_.-]$/.test(character))
    .slice(0, MAX_ERROR_LENGTH)
    .join('');
}

export function sameSecret(received: string, expected: string): boolean {
  const left = Buffer.from(received);
  const right = Buffer.from(expected);
  return left.length === right.length && timingSafeEqual(left, right);
}
