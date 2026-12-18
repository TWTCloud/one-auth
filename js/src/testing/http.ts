import type { Fetch } from '../fetch.ts';

interface Reply {
  status: number;
  contentType: string;
  body: string;
}

/** A request the mock received. */
export interface Recorded {
  method: string;
  url: string;
  headers: Headers;
  body: string;
}

/**
 * A `fetch` that answers from a script and records the requests it gets. A request with no
 * scripted reply fails as a refused connection.
 */
export class MockHttp {
  readonly #replies = new Map<string, Reply[]>();
  readonly #requests: Recorded[] = [];

  readonly fetch: Fetch = async (input, init = {}) => {
    const request = input instanceof Request ? input : undefined;
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const method = (init.method ?? request?.method ?? 'GET').toUpperCase();
    const body = init.body === undefined || init.body === null ? (request ? await request.text() : '') : String(init.body);
    this.#requests.push({ method, url, headers: new Headers(init.headers ?? request?.headers), body });
    const queue = this.#replies.get(key(method, url));
    if (queue === undefined || queue.length === 0) {
      throw new TypeError('fetch failed', { cause: Object.assign(new Error('connection refused'), { code: 'ECONNREFUSED' }) });
    }
    const reply = queue.length > 1 ? queue.shift()! : queue[0]!;
    return new Response(reply.body, { status: reply.status, headers: { 'content-type': reply.contentType } });
  };

  /** Answers `method url` with `status` and a JSON `body`. Several replies are given in order, the last one repeating. */
  reply(method: string, url: string, status: number, body: string): this {
    this.push(method, url, status, 'application/json', body);
    return this;
  }

  /** Replaces every reply to `method url`. */
  set(method: string, url: string, status: number, body: string): void {
    this.#replies.delete(key(method, url));
    this.push(method, url, status, 'application/json', body);
  }

  /** Adds a reply to a mock already in use. */
  push(method: string, url: string, status: number, contentType: string, body: string): void {
    const queue = this.#replies.get(key(method, url)) ?? [];
    queue.push({ status, contentType, body });
    this.#replies.set(key(method, url), queue);
  }

  /** How many requests were sent to `url`. */
  count(url: string): number {
    return this.#requests.filter((request) => request.url === url).length;
  }

  /** The last request sent to `url`. */
  last(url: string): Recorded {
    const request = this.#requests.findLast((candidate) => candidate.url === url);
    if (request === undefined) {
      throw new Error(`no request was sent to ${url}`);
    }
    return request;
  }
}

function key(method: string, url: string): string {
  return `${method.toUpperCase()} ${url}`;
}
