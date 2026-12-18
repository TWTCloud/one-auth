/** Web `Headers` (Hono, fetch) or Node's `IncomingHttpHeaders`. */
export type HeadersInput = Headers | Record<string, string | string[] | undefined>;

/**
 * Every value of a header, its name compared without case. Web `Headers` join repeated values
 * with `, `, which the callers refuse as they refuse a repetition.
 */
export function headerValues(headers: HeadersInput, name: string): string[] {
  if (typeof headers.get === 'function') {
    const value = (headers as Headers).get(name);
    return value === null ? [] : [value];
  }
  const values: string[] = [];
  for (const [key, value] of Object.entries(headers as Record<string, string | string[] | undefined>)) {
    if (key.toLowerCase() !== name || value === undefined) continue;
    values.push(...(Array.isArray(value) ? value : [value]));
  }
  return values;
}
