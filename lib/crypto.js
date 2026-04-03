/**
 * crypto.js — Encryption module for peg-agent.
 *
 * Derives a 32-byte encryption key from the agent's mnemonic using HKDF,
 * then encrypts/decrypts content with AES-256-GCM.
 *
 * Key derivation:
 *   HKDF(SHA-256, mnemonic_seed, salt="peg-agent-encryption", info="v1") → 32 bytes
 *
 * Ciphertext format:
 *   base64( IV[12] || ciphertext || authTag[16] )
 *
 * Uses only Node.js built-in crypto module — no extra dependencies.
 */

import { createHash, hkdfSync, randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';

const HKDF_SALT = 'peg-agent-encryption';
const HKDF_INFO = 'v1';
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const KEY_LENGTH = 32;
const ALGORITHM = 'aes-256-gcm';

/**
 * Derive a 32-byte encryption key from a BIP-39 mnemonic phrase.
 *
 * We hash the mnemonic with SHA-256 to get a fixed-length IKM (input keying material),
 * then run HKDF-SHA256 to derive the final AES key.
 *
 * @param {string} mnemonic - BIP-39 mnemonic phrase
 * @returns {Buffer} 32-byte encryption key
 */
export function deriveEncryptionKey(mnemonic) {
  if (!mnemonic || typeof mnemonic !== 'string') {
    throw new Error('Mnemonic is required to derive encryption key');
  }

  // Use SHA-256 of the mnemonic as IKM (input keying material)
  const ikm = createHash('sha256').update(mnemonic, 'utf-8').digest();

  // HKDF-SHA256 → 32 bytes
  const key = hkdfSync('sha256', ikm, HKDF_SALT, HKDF_INFO, KEY_LENGTH);

  return Buffer.from(key);
}

/**
 * Encrypt plaintext using AES-256-GCM.
 *
 * @param {string} plaintext - Content to encrypt
 * @param {Buffer} key - 32-byte encryption key (from deriveEncryptionKey)
 * @returns {string} base64(IV || ciphertext || authTag)
 */
export function encrypt(plaintext, key) {
  if (!key || key.length !== KEY_LENGTH) {
    throw new Error(`Encryption key must be ${KEY_LENGTH} bytes`);
  }

  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });

  const encrypted = Buffer.concat([
    cipher.update(plaintext, 'utf-8'),
    cipher.final(),
  ]);

  const authTag = cipher.getAuthTag();

  // Pack: IV || ciphertext || authTag
  const packed = Buffer.concat([iv, encrypted, authTag]);

  return packed.toString('base64');
}

/**
 * Decrypt ciphertext produced by encrypt().
 *
 * @param {string} ciphertext - base64(IV || ciphertext || authTag)
 * @param {Buffer} key - 32-byte encryption key (from deriveEncryptionKey)
 * @returns {string} Decrypted plaintext
 */
export function decrypt(ciphertext, key) {
  if (!key || key.length !== KEY_LENGTH) {
    throw new Error(`Encryption key must be ${KEY_LENGTH} bytes`);
  }

  const packed = Buffer.from(ciphertext, 'base64');

  if (packed.length < IV_LENGTH + AUTH_TAG_LENGTH + 1) {
    throw new Error('Ciphertext too short — invalid format');
  }

  const iv = packed.subarray(0, IV_LENGTH);
  const authTag = packed.subarray(packed.length - AUTH_TAG_LENGTH);
  const encryptedData = packed.subarray(IV_LENGTH, packed.length - AUTH_TAG_LENGTH);

  const decipher = createDecipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([
    decipher.update(encryptedData),
    decipher.final(),
  ]);

  return decrypted.toString('utf-8');
}

/**
 * Check if a string looks like it was encrypted by this module.
 * Heuristic: valid base64, and decoded length > IV + authTag minimum.
 *
 * @param {string} text - String to check
 * @returns {boolean}
 */
export function isEncrypted(text) {
  if (!text || typeof text !== 'string') return false;

  // Must be valid base64
  const base64Regex = /^[A-Za-z0-9+/]+=*$/;
  if (!base64Regex.test(text.trim())) return false;

  try {
    const decoded = Buffer.from(text.trim(), 'base64');
    // Minimum size: 12 (IV) + 1 (ciphertext) + 16 (authTag) = 29
    return decoded.length >= IV_LENGTH + AUTH_TAG_LENGTH + 1;
  } catch {
    return false;
  }
}
