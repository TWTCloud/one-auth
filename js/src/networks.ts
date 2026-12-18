import { isIPv4, isIPv6 } from 'node:net';

/** A CIDR network, or a single address as a host network. Plain data, so that settings print as JSON. */
export interface Network {
  family: 4 | 6;
  /** The address in canonical form, before any check of its host bits. */
  address: string;
  prefix: number;
}

/** Parses `192.0.2.0/24`, `2001:db8::/32` or a bare address; `undefined` when it is neither. */
export function parseNetwork(text: string): Network | undefined {
  const [address, prefix, ...rest] = text.trim().split('/');
  if (address === undefined || rest.length > 0) {
    return undefined;
  }
  const parsed = parseAddress(address);
  if (parsed === undefined) {
    return undefined;
  }
  const maximum = parsed.family === 4 ? 32 : 128;
  if (prefix !== undefined && (!/^\d{1,3}$/.test(prefix) || Number(prefix) > maximum)) {
    return undefined;
  }
  return { family: parsed.family, address: parsed.canonical, prefix: prefix === undefined ? maximum : Number(prefix) };
}

export interface Address {
  family: 4 | 6;
  canonical: string;
  value: bigint;
}

export function parseAddress(text: string): Address | undefined {
  if (isIPv4(text)) {
    return { family: 4, canonical: text, value: text.split('.').reduce((value, octet) => (value << 8n) | BigInt(octet), 0n) };
  }
  if (isIPv6(text) && !text.includes('%')) {
    // The URL parser writes the address in canonical form, an embedded IPv4 address in hexadecimal.
    const canonical = new URL(`http://[${text}]/`).hostname.slice(1, -1);
    const [head = '', tail = ''] = canonical.split('::');
    const groups = (part: string) => (part === '' ? [] : part.split(':'));
    const known = [...groups(head), ...groups(tail)];
    const all = canonical.includes('::')
      ? [...groups(head), ...Array<string>(8 - known.length).fill('0'), ...groups(tail)]
      : known;
    return { family: 6, canonical, value: all.reduce((value, group) => (value << 16n) | BigInt(`0x${group}`), 0n) };
  }
  return undefined;
}
