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

  // Master authentication key (MASTER level, purpose AUTHENTICATION)
  const authMaster = deriveKey(mnemonic, `${BASE_PATH}/0/0`);
  // High-level authentication key (HIGH level, purpose AUTHENTICATION)
  const authHigh = deriveKey(mnemonic, `${BASE_PATH}/0/1`);
  // Transfer key (CRITICAL level, purpose TRANSFER)
  const transfer = deriveKey(mnemonic, `${BASE_PATH}/0/2`);
  // Asset lock funding key (for identity creation / top-up)
  const funding = deriveKey(mnemonic, `${BASE_PATH}/1/0`);

  return {
    authMaster: {
      privateKey: authMaster.privateKey,
      publicKey: authMaster.publicKey,
      wif: privateKeyToWIF(authMaster.privateKey, network),
      path: `${BASE_PATH}/0/0`,
    },
    authHigh: {
      privateKey: authHigh.privateKey,
      publicKey: authHigh.publicKey,
      wif: privateKeyToWIF(authHigh.privateKey, network),
      path: `${BASE_PATH}/0/1`,
    },
    transfer: {
      privateKey: transfer.privateKey,
      publicKey: transfer.publicKey,
      wif: privateKeyToWIF(transfer.privateKey, network),
      path: `${BASE_PATH}/0/2`,
    },
    funding: {
      privateKey: funding.privateKey,
      publicKey: funding.publicKey,
      wif: privateKeyToWIF(funding.privateKey, network),
      path: `${BASE_PATH}/1/0`,
    },
  };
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
