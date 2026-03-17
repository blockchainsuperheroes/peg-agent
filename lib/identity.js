/**
 * identity.js — Identity creation, fetching, and DPNS registration.
 *
 * NOTE: Identity creation on Dash Platform requires an "asset lock" —
 * a special L1 Dash transaction that locks funds which get converted
 * to Platform credits. This is a two-step process:
 *
 *   1. Send Dash to a special asset-lock output on L1 (requires a funded Dash wallet)
 *   2. Use the asset lock proof to register the identity on Platform
 *
 * This module provides:
 *   - fetchIdentity: look up an existing identity by ID
 *   - getBalance: check identity credit balance
 *   - registerDpnsName: register a .dash username
 *   - createIdentityFromAssetLock: register identity from a pre-built asset lock
 *
 * For the `create` CLI command, we guide agents through the process
 * including the funding step.
 */

import { getSdk, withRetry } from './sdk.js';
import { IdentitySigner } from '@dashevo/evo-sdk';

/**
 * Fetch an identity by its ID string.
 * Returns the WASM Identity object or null.
 */
export async function fetchIdentity(identityId, network = 'mainnet') {
  const sdk = await getSdk(network);
  return withRetry(() => sdk.identities.fetch(identityId));
}

/**
 * Get balance and revision for an identity.
 */
export async function getBalanceAndRevision(identityId, network = 'mainnet') {
  const sdk = await getSdk(network);
  const result = await withRetry(() => sdk.identities.balanceAndRevision(identityId));
  if (!result) return null;
  return {
    balance: Number(result.balance ?? 0n),
    revision: Number(result.revision ?? 0n),
  };
}

/**
 * Check if a DPNS name is available.
 */
export async function isNameAvailable(label, network = 'mainnet') {
  const sdk = await getSdk(network);
  return withRetry(() => sdk.dpns.isNameAvailable(label));
}

/**
 * Register a DPNS name for an identity.
 * Requires the identity to exist and have sufficient credits.
 *
 * @param {string} label - The username (without .dash)
 * @param {string} identityId - Platform identity ID
 * @param {number} publicKeyId - ID of the key to use for signing
 * @param {string} privateKeyWif - WIF-encoded private key matching publicKeyId
 * @param {string} network - 'mainnet' or 'testnet'
 */
export async function registerDpnsName(label, identityId, publicKeyId, privateKeyWif, network = 'mainnet') {
  const sdk = await getSdk(network);

  const identity = await withRetry(() => sdk.identities.fetch(identityId));
  if (!identity) throw new Error(`Identity not found: ${identityId}`);

  const identityKey = identity.getPublicKeyById(publicKeyId);
  if (!identityKey) throw new Error(`Key ${publicKeyId} not found on identity`);

  const signer = new IdentitySigner();
  signer.addKeyFromWif(privateKeyWif);

  console.log(`[peg-agent] Registering DPNS name "${label}" for ${identityId}…`);
  await withRetry(() => sdk.dpns.registerName({
    label,
    identity,
    identityKey,
    signer,
  }));

  console.log(`[peg-agent] DPNS name "${label}.dash" registered successfully.`);
  return { label, fullName: `${label}.dash` };
}

/**
 * Resolve a DPNS name to an identity ID.
 */
export async function resolveDpnsName(label, network = 'mainnet') {
  const sdk = await getSdk(network);
  try {
    const doc = await withRetry(() => sdk.dpns.resolveName(label));
    if (!doc) return null;
    const json = typeof doc.toJSON === 'function' ? doc.toJSON() : doc;
    return json;
  } catch {
    return null;
  }
}
