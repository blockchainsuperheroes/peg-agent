/**
 * wallet.js — Mnemonic-based key derivation for Dash Platform identities.
 *
 * Uses DIP-13 derivation paths (same as dash-bridge / pasta):
 *   [0] Authentication MASTER  — m/9'/coinType'/5'/0'/0'/0'/0'
 *   [1] Authentication HIGH    — m/9'/coinType'/5'/0'/0'/0'/1'
 *   [2] Authentication CRITICAL — m/9'/coinType'/5'/0'/0'/0'/2'
 *   [3] Transfer CRITICAL      — m/9'/coinType'/5'/0'/0'/0'/3'
 *   [4] Encryption MEDIUM      — m/9'/coinType'/5'/0'/0'/0'/4'
 *
 * Asset lock funding uses BIP-44: m/44'/coinType'/0'/0/0
 *
 * All identity keys are secp256k1 (ECDSA_SECP256K1, type 0).
 */

import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HDKey } from '@scure/bip32';
import { sha256 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import bs58check from 'bs58check';

// DIP-13 constants
const DIP9_PURPOSE = 9;
const DIP13_IDENTITY_FEATURE = 5;
const ECDSA_KEY_TYPE = 0;
const IDENTITY_INDEX = 0;

// BIP-44
const BIP44_PURPOSE = 44;

// Coin types
const COIN_MAINNET = 5;
const COIN_TESTNET = 1;

function getCoinType(network) {
  return network === 'mainnet' ? COIN_MAINNET : COIN_TESTNET;
}

/**
 * Generate a fresh 12-word BIP-39 mnemonic.
 */
export function generateNewMnemonic() {
  return generateMnemonic(wordlist, 128);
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
 * DIP-13 identity key path.
 * m/9'/coinType'/5'/0'/keyType'/identityIndex'/keyIndex'
 */
export function getDIP13Path(keyIndex, network = 'mainnet', identityIndex = IDENTITY_INDEX) {
  const coinType = getCoinType(network);
  return `m/${DIP9_PURPOSE}'/${coinType}'/${DIP13_IDENTITY_FEATURE}'/0'/${ECDSA_KEY_TYPE}'/${identityIndex}'/${keyIndex}'`;
}

/**
 * BIP-44 asset lock funding path.
 * m/44'/coinType'/0'/0/0
 */
export function getBIP44Path(network = 'mainnet') {
  const coinType = getCoinType(network);
  return `m/${BIP44_PURPOSE}'/${coinType}'/0'/0/0`;
}

/**
 * Convert raw 32-byte private key to Dash WIF.
 */
export function privateKeyToWIF(privKeyBytes, network = 'mainnet') {
  const prefix = network === 'mainnet' ? 0xcc : 0xef;
  const buf = new Uint8Array(34);
  buf[0] = prefix;
  buf.set(privKeyBytes, 1);
  buf[33] = 0x01;
  return bs58check.encode(buf);
}

/**
 * RIPEMD160(SHA256(data))
 */
export function hash160(data) {
  return ripemd160(sha256(data));
}

/**
 * Derive the full identity key set from a mnemonic using DIP-13.
 *
 * Document writes require HIGH or CRITICAL level keys (key 1 or 2).
 * MASTER (key 0) cannot sign document state transitions.
 */
export function deriveKeys(mnemonic, network = 'mainnet') {
  if (!isValidMnemonic(mnemonic)) {
    throw new Error('Invalid mnemonic phrase');
  }

  const makeKey = (idx) => {
    const path = getDIP13Path(idx, network);
    const k = deriveKey(mnemonic, path);
    return {
      privateKey: k.privateKey,
      publicKey: k.publicKey,
      wif: privateKeyToWIF(k.privateKey, network),
      path,
      keyId: idx,
    };
  };

  const fundingPath = getBIP44Path(network);
  const funding = deriveKey(mnemonic, fundingPath);

  return {
    authMaster:   makeKey(0), // AUTHENTICATION / MASTER
    authHigh:     makeKey(1), // AUTHENTICATION / HIGH — use this for document writes
    authCritical: makeKey(2), // AUTHENTICATION / CRITICAL
    transfer:     makeKey(3), // TRANSFER / CRITICAL
    encryption:   makeKey(4), // ENCRYPTION / MEDIUM
    funding: {
      privateKey: funding.privateKey,
      publicKey: funding.publicKey,
      wif: privateKeyToWIF(funding.privateKey, network),
      path: fundingPath,
    },
  };
}

/**
 * Get a Dash address (P2PKH) from a public key.
 */
export function publicKeyToAddress(pubKey, network = 'mainnet') {
  const prefix = network === 'mainnet' ? 0x4c : 0x8c;
  const h = hash160(pubKey);
  const buf = new Uint8Array(21);
  buf[0] = prefix;
  buf.set(h, 1);
  return bs58check.encode(buf);
}

/**
 * Find the WIF private key that matches a given public key hash.
 * Searches all identity keys derived from the mnemonic.
 */
export function findKeyByHash(mnemonic, targetHash, network = 'mainnet') {
  const keys = deriveKeys(mnemonic, network);
  for (const [name, key] of Object.entries(keys)) {
    if (!key.publicKey) continue;
    const h = Buffer.from(hash160(key.publicKey)).toString('hex');
    if (h === targetHash) {
      return { name, ...key };
    }
  }
  return null;
}
