import type { OneAuthError } from './error.ts';

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** A text claim; `null` is an absent one. */
export function optionalString(value: unknown, malformed: () => OneAuthError): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') throw malformed();
  return value;
}

/** A boolean claim; some providers send `"true"` and `"false"` as strings, and `null` is an absent one. */
export function optionalBoolean(value: unknown, malformed: () => OneAuthError): boolean | undefined {
  if (value === undefined || value === null) return undefined;
  if (value === true || value === 'true') return true;
  if (value === false || value === 'false') return false;
  throw malformed();
}
