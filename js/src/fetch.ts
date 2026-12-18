import { isIPv4 } from 'node:net';

import { OneAuthError, type Step } from './error.ts';

export type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export const REQUEST_TIMEOUT_MS = 10_000;

/** Whether `url` is plain HTTP to the local machine. */
export function isLoopback(url: URL): boolean {
  if (url.protocol !== 'http:') {
    return false;
  }
  const host = url.hostname;
  return host === 'localhost' || host === '[::1]' || (isIPv4(host) && host.startsWith('127.'));
}

/** HTTPS, or plain HTTP to the local machine when `loopbackAllowed`, as for tests. */
export function isAcceptable(url: URL, loopbackAllowed: boolean): boolean {
  return (url.protocol === 'https:' && url.hostname !== '') || (loopbackAllowed && isLoopback(url));
}

/**
 * Wraps `fetch` so that no redirection is followed and every request has a deadline. A request
 * that cannot be sent becomes an error that names `step` only; a redirection is returned as is.
 */
export function sendRequest(fetch: Fetch, step: Step): Fetch {
  return async (input, init = {}) => {
    const deadline = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
    const signal = init.signal ? AbortSignal.any([init.signal, deadline]) : deadline;
    try {
      return await fetch(input, { ...init, redirect: 'manual', signal });
    } catch (error) {
      throw new OneAuthError('unreachable', { step, reason: transportProblem(error) });
    }
  };
}

/** `sendRequest`, where a redirection is an error too. */
export function guardedFetch(fetch: Fetch, step: Step): Fetch {
  return async (input, init) => {
    const response = await sendRequest(fetch, step)(input, init);
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      throw new OneAuthError('status', { step, status: response.status });
    }
    return response;
  };
}

/** Sends a `GET` and returns the JSON body of a successful response. Anything else is an error. */
export async function getJson(fetch: Fetch, step: Step, url: string, headers: Record<string, string> = {}): Promise<unknown> {
  const response = await guardedFetch(fetch, step)(url, { headers });
  if (!response.ok) {
    await response.body?.cancel();
    throw new OneAuthError('status', { step, status: response.status });
  }
  try {
    return JSON.parse(await response.text());
  } catch {
    throw new OneAuthError('unreadable', { step });
  }
}

// The message of a transport error may quote what was sent: only its kind is kept.
function transportProblem(error: unknown): string {
  if (error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError')) {
    return 'the request timed out';
  }
  const code = error instanceof Error && error.cause instanceof Error ? (error.cause as { code?: unknown }).code : undefined;
  return typeof code === 'string' && /^[A-Z_]+$/.test(code) ? `the request could not be sent (${code})` : 'the request could not be sent';
}
