/**
 * documents.js — Document read/write operations on Dash Platform.
 *
 * Provides high-level helpers for:
 *   - Submitting documents to a data contract
 *   - Querying documents by various criteria
 *   - Fetching a single document by ID
 *
 * Size constraints (enforced by Platform):
 *   - Max state transition: 20,480 bytes (20 KiB)
 *   - Max field value:       5,120 bytes (5 KiB)
 *
 * Documents persist indefinitely (storage fee covers ~50 years).
 */

import { getSdk, withRetry } from './sdk.js';
import { IdentitySigner, Document } from '@dashevo/evo-sdk';
import { findKeyByHash, deriveKeys, hash160 } from './wallet.js';

const MAX_FIELD_BYTES = 5120;

/**
 * Submit a document to a data contract.
 *
 * @param {string} contractId - Data contract ID
 * @param {string} documentType - Document type name (e.g. 'note', 'message')
 * @param {string} ownerId - Identity ID of the document owner
 * @param {Record<string, unknown>} data - Document properties
 * @param {string} privateKeyWifOrMnemonic - WIF private key or mnemonic phrase (auto-derives)
 * @param {number} signingKeyId - ID of the identity key to use (default: auto-detect)
 * @param {string} network - 'mainnet' or 'testnet'
 */
export async function submitDocument(contractId, documentType, ownerId, data, privateKeyWifOrMnemonic, signingKeyId = 1, network = 'mainnet') {
  // Validate field sizes
  for (const [key, value] of Object.entries(data)) {
    if (typeof value === 'string') {
      const bytes = new TextEncoder().encode(value);
      if (bytes.length > MAX_FIELD_BYTES) {
        throw new Error(`Field "${key}" is ${bytes.length} bytes — exceeds the 5 KiB per-field limit. Split into chunks.`);
      }
    }
  }

  const sdk = await getSdk(network);

  // Fetch identity and signing key
  const identity = await withRetry(() => sdk.identities.fetch(ownerId));
  if (!identity) throw new Error(`Identity not found: ${ownerId}`);

  // Auto-detect key: if mnemonic provided, find matching WIF by scanning identity keys
  let privateKeyWif = privateKeyWifOrMnemonic;
  const isMnemonic = privateKeyWifOrMnemonic.split(' ').length >= 12;

  if (isMnemonic) {
    // Try each identity key and match by computing hash of raw pubkey data
    // Prefer HIGH (securityLevel 2) or CRITICAL (1) keys for document writes
    // securityLevel: 0=MASTER, 1=CRITICAL, 2=HIGH, 3=MEDIUM
    const keys = deriveKeys(privateKeyWifOrMnemonic, network);
    const candidates = [];

    for (let kid = 0; kid < 5; kid++) {
      const ik = identity.getPublicKeyById(kid);
      if (!ik) continue;
      const keyJson = typeof ik.toJSON === 'function' ? ik.toJSON() : ik;
      if (!keyJson.data) continue;
      // Only AUTHENTICATION keys (purpose 0) with HIGH or CRITICAL security
      if (keyJson.purpose !== 0) continue;
      if (keyJson.securityLevel !== 1 && keyJson.securityLevel !== 2) continue;

      const identityPubKey = Uint8Array.from(keyJson.data);
      const identityHash = Buffer.from(hash160(identityPubKey)).toString('hex');
      const found = findKeyByHash(privateKeyWifOrMnemonic, identityHash, network);
      if (found) {
        candidates.push({ wif: found.wif, keyId: kid, path: found.path, securityLevel: keyJson.securityLevel });
      }
    }

    if (candidates.length > 0) {
      // Prefer HIGH (2) over CRITICAL (1) to preserve critical for sensitive ops
      candidates.sort((a, b) => b.securityLevel - a.securityLevel);
      const best = candidates[0];
      privateKeyWif = best.wif;
      signingKeyId = best.keyId;
      console.log(`[peg-agent] Auto-matched key ${best.keyId} (${best.securityLevel === 2 ? 'HIGH' : 'CRITICAL'}) via ${best.path}`);
    } else {
      throw new Error('Could not match any HIGH/CRITICAL authentication key to the provided mnemonic.');
    }
  }

  const identityKey = identity.getPublicKeyById(signingKeyId);
  if (!identityKey) throw new Error(`Key ${signingKeyId} not found on identity`);

  const signer = new IdentitySigner();
  signer.addKeyFromWif(privateKeyWif);

  // Build document
  const document = new Document({
    properties: data,
    documentTypeName: documentType,
    dataContractId: contractId,
    ownerId,
    revision: BigInt(1),
  });

  console.log(`[peg-agent] Submitting ${documentType} document to contract ${contractId}…`);

  // Use SDK high-level create
  await withRetry(() => sdk.documents.create({
    document,
    identityKey,
    signer,
  }));

  const docId = getDocumentId(document);
  console.log(`[peg-agent] Document created: ${docId}`);

  return {
    documentId: docId,
    contractId,
    documentType,
    ownerId,
    data,
  };
}

/**
 * Query documents from a data contract.
 *
 * @param {string} contractId - Data contract ID
 * @param {string} documentType - Document type name
 * @param {object} opts - Query options
 * @param {Array} opts.where - Where clauses, e.g. [['$ownerId', '==', 'abc']]
 * @param {Array} opts.orderBy - Order by clauses
 * @param {number} opts.limit - Max results (default 20)
 * @param {string} network
 */
export async function queryDocuments(contractId, documentType, opts = {}, network = 'mainnet') {
  const sdk = await getSdk(network);

  const queryParams = {
    dataContractId: contractId,
    documentTypeName: documentType,
    limit: opts.limit || 20,
  };

  if (opts.where) queryParams.where = opts.where;
  if (opts.orderBy) queryParams.orderBy = opts.orderBy;
  if (opts.startAfter) queryParams.startAfter = opts.startAfter;

  const response = await withRetry(() => sdk.documents.query(queryParams));

  // Normalize response (SDK v3 can return Map or Array)
  let docs = [];
  if (response instanceof Map) {
    docs = Array.from(response.values())
      .filter(Boolean)
      .map(d => typeof d.toJSON === 'function' ? d.toJSON() : d);
  } else if (Array.isArray(response)) {
    docs = response.map(d => typeof d.toJSON === 'function' ? d.toJSON() : d);
  }

  return docs;
}

/**
 * Fetch a single document by ID.
 */
export async function getDocument(contractId, documentType, documentId, network = 'mainnet') {
  const sdk = await getSdk(network);
  const doc = await withRetry(() => sdk.documents.get(contractId, documentType, documentId));
  if (!doc) return null;
  return typeof doc.toJSON === 'function' ? doc.toJSON() : doc;
}

/**
 * Fetch a data contract by ID (useful for inspecting schema).
 */
export async function fetchContract(contractId, network = 'mainnet') {
  const sdk = await getSdk(network);
  const contract = await withRetry(() => sdk.contracts.fetch(contractId));
  if (!contract) return null;
  return typeof contract.toJSON === 'function' ? contract.toJSON() : contract;
}

/**
 * Extract document ID from a Document object.
 */
function getDocumentId(document) {
  const id = document.id;
  if (typeof id === 'string') return id;
  if (id?.toString) return id.toString();
  const json = document.toJSON();
  if (json.$id) return json.$id;
  throw new Error('Unable to extract document ID');
}
