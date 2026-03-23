/**
 * wallet.js — Mnemonic-based key derivation for Dash Platform identities.
 *
 * Derives all required keys from a single BIP-39 mnemonic so agents
 * never have to think about Dash key management.
 *
 * Key layout (BIP-44 for Dash, m/44'/5'/0'/...):
 *   - Authentication key (MASTER):  m/44'/5'/0'/0/0
 *   - Authentication key (HIGH):    m/44'/5'/0'/0/1
 *   - Transfer key:                 m/44'/5'/0'/0/2
 *   - Asset lock funding:           m/44'/5'/0'/1/0  (change path)
 *
 * All keys are secp256k1 (ECDSA_SECP256K1, type 0).
 */

import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HDKey } from '@scure/bip32';
import { sha256 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import bs58check from 'bs58check';

// Dash BIP-44 coin type
const DASH_COIN_TYPE = 5;
const BASE_PATH = `m/44'/${DASH_COIN_TYPE}'/0'`;
// DIP-13 identity key path (used by dash-bridge / pasta)
const DIP13_IDENTITY_PATH = `m/9'/5'/5'/0'/0'/0'`;

/**
 * Generate a fresh 12-word BIP-39 mnemonic.
 */
export function generateNewMnemonic() {
  return generateMnemonic(wordlist, 128); // 12 words
}

/**
 * Validate a mnemonic phrase.
 */
export function isValidMnemonic(phrase) {
  return validateMnemonic(phrase, wordlist);
}

/**
 * Derive an HDKey from mnemonic + derivation path.
 */
function deriveKey(mnemonic, path) {
  const seed = mnemonicToSeedSync(mnemonic);
  const master = HDKey.fromMasterSeed(seed);
  return master.derive(path);
}

/**
 * Convert a raw 32-byte private key to Dash WIF (mainnet or testnet).
 * Mainnet prefix: 0xCC, Testnet prefix: 0xEF
 */
export function privateKeyToWIF(privKeyBytes, network = 'mainnet') {
  const prefix = network === 'mainnet' ? 0xcc : 0xef;
  // WIF = base58check( prefix || privkey || 0x01 [compressed flag] )
  const buf = new Uint8Array(34);
  buf[0] = prefix;
  buf.set(privKeyBytes, 1);
  buf[33] = 0x01; // compressed
  return bs58check.encode(buf);
}

/**
 * RIPEMD160(SHA256(data))
 */
export function hash160(data) {
  return ripemd160(sha256(data));
}

/**
 * Derive the full key set from a mnemonic.
 * Returns everything needed for identity creation and document operations.
 */
export function deriveKeys(mnemonic, network = 'mainnet') {
  if (!isValidMnemonic(mnemonic)) {
    throw new Error('Invalid mnemonic phrase');
  }

  // Try DIP-13 identity paths first (used by dash-bridge / pasta)
  // Keys 0-4 at m/9'/5'/5'/0'/0'/0'/{0-4}'
  const dip13_0 = deriveKey(mnemonic, `${DIP13_IDENTITY_PATH}/0'`);
  const dip13_1 = deriveKey(mnemonic, `${DIP13_IDENTITY_PATH}/1'`);
  const dip13_2 = deriveKey(mnemonic, `${DIP13_IDENTITY_PATH}/2'`);
  const dip13_3 = deriveKey(mnemonic, `${DIP13_IDENTITY_PATH}/3'`);
  const dip13_4 = deriveKey(mnemonic, `${DIP13_IDENTITY_PATH}/4'`);

  // BIP-44 standard paths (fallback for newly created identities)
  const bip44_0 = deriveKey(mnemonic, `${BASE_PATH}/0/0`);
  const bip44_1 = deriveKey(mnemonic, `${BASE_PATH}/0/1`);
  const bip44_2 = deriveKey(mnemonic, `${BASE_PATH}/0/2`);
  const bip44_funding = deriveKey(mnemonic, `${BASE_PATH}/1/0`);

  return {
    // DIP-13 keys (identity keys for bridge-created identities)
    dip13: [
      { privateKey: dip13_0.privateKey, publicKey: dip13_0.publicKey, wif: privateKeyToWIF(dip13_0.privateKey, network), path: `${DIP13_IDENTITY_PATH}/0'`, keyId: 0 },
      { privateKey: dip13_1.privateKey, publicKey: dip13_1.publicKey, wif: privateKeyToWIF(dip13_1.privateKey, network), path: `${DIP13_IDENTITY_PATH}/1'`, keyId: 1 },
      { privateKey: dip13_2.privateKey, publicKey: dip13_2.publicKey, wif: privateKeyToWIF(dip13_2.privateKey, network), path: `${DIP13_IDENTITY_PATH}/2'`, keyId: 2 },
      { privateKey: dip13_3.privateKey, publicKey: dip13_3.publicKey, wif: privateKeyToWIF(dip13_3.privateKey, network), path: `${DIP13_IDENTITY_PATH}/3'`, keyId: 3 },
      { privateKey: dip13_4.privateKey, publicKey: dip13_4.publicKey, wif: privateKeyToWIF(dip13_4.privateKey, network), path: `${DIP13_IDENTITY_PATH}/4'`, keyId: 4 },
    ],
    // BIP-44 keys (standard derivation)
    authMaster: {
      privateKey: bip44_0.privateKey,
      publicKey: bip44_0.publicKey,
      wif: privateKeyToWIF(bip44_0.privateKey, network),
      path: `${BASE_PATH}/0/0`,
    },
    authHigh: {
      privateKey: bip44_1.privateKey,
      publicKey: bip44_1.publicKey,
      wif: privateKeyToWIF(bip44_1.privateKey, network),
      path: `${BASE_PATH}/0/1`,
    },
    transfer: {
      privateKey: bip44_2.privateKey,
      publicKey: bip44_2.publicKey,
      wif: privateKeyToWIF(bip44_2.privateKey, network),
      path: `${BASE_PATH}/0/2`,
    },
    funding: {
      privateKey: bip44_funding.privateKey,
      publicKey: bip44_funding.publicKey,
      wif: privateKeyToWIF(bip44_funding.privateKey, network),
      path: `${BASE_PATH}/1/0`,
    },
  };
}

/**
 * Find the WIF private key that matches a given public key hash.
 * Tries both DIP-13 and BIP-44 derivation paths.
 *
 * @param {string} mnemonic
 * @param {string} pubKeyHash - Hex-encoded RIPEMD160(SHA256(pubkey))
 * @param {string} network
 * @returns {{ wif: string, keyId: number, path: string } | null}
 */
export function findKeyByHash(mnemonic, pubKeyHash, network = 'mainnet') {
  const keys = deriveKeys(mnemonic, network);
  const target = pubKeyHash.toLowerCase();

  // Check DIP-13 keys first
  for (const k of keys.dip13) {
    const h = Buffer.from(hash160(k.publicKey)).toString('hex');
    if (h === target) return { wif: k.wif, keyId: k.keyId, path: k.path };
  }

  // Check BIP-44 keys
  for (const [name, k] of Object.entries(keys)) {
    if (name === 'dip13') continue;
    if (!k.publicKey) continue;
    const h = Buffer.from(hash160(k.publicKey)).toString('hex');
    if (h === target) return { wif: k.wif, keyId: -1, path: k.path };
  }

  return null;
}

/**
 * Get a Dash address (P2PKH) from a public key.
 * Mainnet prefix: 0x4C (76), Testnet prefix: 0x8C (140)
 */
export function publicKeyToAddress(pubKey, network = 'mainnet') {
  const prefix = network === 'mainnet' ? 0x4c : 0x8c;
  const h = hash160(pubKey);
  const buf = new Uint8Array(21);
  buf[0] = prefix;
  buf.set(h, 1);
  return bs58check.encode(buf);
}
