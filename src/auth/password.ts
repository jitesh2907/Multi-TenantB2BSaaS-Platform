import * as nodeCrypto from 'node:crypto';
import { promisify } from 'node:util';

type NodeArgon2Fn = (
  algorithm: 'argon2d' | 'argon2i' | 'argon2id',
  parameters: {
    message: string | Buffer;
    nonce: string | Buffer;
    memory: number;
    passes: number;
    parallelism: number;
    tagLength: number;
  },
  callback: (err: Error | null, derivedKey: Buffer) => void,
) => void;

const nodeArgon2 = (nodeCrypto as unknown as { argon2: NodeArgon2Fn }).argon2;
const { randomBytes, timingSafeEqual } = nodeCrypto;
const argon2Async = promisify(nodeArgon2);

export interface Argon2Options {
  memory?: number;
  passes?: number;
  parallelism?: number;
  tagLength?: number;
  saltLength?: number;
}

// OWASP-aligned Argon2id defaults (64 MiB, 3 iterations, 1 lane)
export const DEFAULT_ARGON2_OPTIONS: Required<Argon2Options> = {
  memory: 65_536,
  passes: 3,
  parallelism: 1,
  tagLength: 32,
  saltLength: 16,
};

function toUnpaddedBase64(buf: Buffer): string {
  return buf.toString('base64').replace(/=+$/g, '');
}

function fromUnpaddedBase64(str: string): Buffer {
  const padLen = (4 - (str.length % 4)) % 4;
  return Buffer.from(str + '='.repeat(padLen), 'base64');
}

/**
 * Hashes a plaintext password using Argon2id and returns a PHC-formatted string:
 * `$argon2id$v=19$m=<memory>,t=<passes>,p=<parallelism>$<salt>$<hash>`
 */
export async function hashPassword(
  password: string,
  options: Argon2Options = {},
): Promise<string> {
  if (!password) {
    throw new Error('Password must not be empty.');
  }

  const opts = { ...DEFAULT_ARGON2_OPTIONS, ...options };
  const salt = randomBytes(opts.saltLength);

  const derived = await argon2Async('argon2id', {
    message: password,
    nonce: salt,
    memory: opts.memory,
    passes: opts.passes,
    parallelism: opts.parallelism,
    tagLength: opts.tagLength,
  });

  return `$argon2id$v=19$m=${opts.memory},t=${opts.passes},p=${opts.parallelism}$${toUnpaddedBase64(salt)}$${toUnpaddedBase64(derived)}`;
}

/**
 * Verifies a plaintext password against a PHC-formatted Argon2id hash in constant time.
 */
export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  if (!password || !storedHash) {
    return false;
  }

  const parts = storedHash.split('$');
  // Expected: ['', 'argon2id', 'v=19', 'm=...,t=...,p=...', '<salt>', '<hash>']
  if (parts.length !== 6 || parts[1] !== 'argon2id' || parts[2] !== 'v=19') {
    return false;
  }

  const paramMatch = /^m=(\d+),t=(\d+),p=(\d+)$/.exec(parts[3]);
  if (!paramMatch) {
    return false;
  }

  const memory = Number(paramMatch[1]);
  const passes = Number(paramMatch[2]);
  const parallelism = Number(paramMatch[3]);
  const salt = fromUnpaddedBase64(parts[4]);
  const expectedDigest = fromUnpaddedBase64(parts[5]);

  if (salt.length === 0 || expectedDigest.length === 0) {
    return false;
  }

  const derived = await argon2Async('argon2id', {
    message: password,
    nonce: salt,
    memory,
    passes,
    parallelism,
    tagLength: expectedDigest.length,
  });

  if (derived.length !== expectedDigest.length) {
    return false;
  }

  return timingSafeEqual(derived, expectedDigest);
}
