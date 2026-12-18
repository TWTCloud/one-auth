import { OneAuthError, type Step } from './error.ts';

/** A document is fetched at most once a minute, and a failed fetch is not tried again within a minute. */
export const RETRY_INTERVAL_MS = 60_000;

/** Times of the last fetch and of the last failure, in milliseconds. */
export class Attempts {
  #last: number | undefined;
  #lastFailure: number | undefined;

  /** Whether a cached document may be fetched again now; if so, records the attempt. */
  startRefresh(now: number): boolean {
    if (recent(this.#last, now)) {
      return false;
    }
    this.#last = now;
    return true;
  }

  /** Records a first fetch, refused while the previous one failed less than a minute ago. */
  startFirst(now: number, step: Step): void {
    if (recent(this.#lastFailure, now)) {
      throw new OneAuthError('unreachable', {
        step,
        reason: 'the previous attempt failed less than a minute ago',
      });
    }
    this.#last = now;
  }

  failed(now: number): void {
    this.#lastFailure = now;
  }

  /** Pretends every attempt happened `ms` earlier. For tests. */
  backdate(ms: number): void {
    if (this.#last !== undefined) this.#last -= ms;
    if (this.#lastFailure !== undefined) this.#lastFailure -= ms;
  }
}

function recent(time: number | undefined, now: number): boolean {
  return time !== undefined && now - time < RETRY_INTERVAL_MS;
}
