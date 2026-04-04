/**
 * chunker.js — Chunking + compression module for peg-agent.
 *
 * Handles files that exceed Dash Platform's per-field size limit (5 KiB)
 * by compressing, encrypting, and splitting into manageable chunks.
 *
 * Flow (chunkFile):
 *   original content → SHA-256 checksum → gzip compress → base64 →
 *   encrypt (AES-256-GCM) → split into ≤4000-byte chunks → encrypted manifest
 *
 * Flow (reassembleFile):
 *   decrypt manifest → sort chunks by index → concatenate →
 *   decrypt → base64 decode → gunzip → verify SHA-256 checksum
 */

import { gzipSync, gunzipSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { encrypt, decrypt } from './crypto.js';

const MAX_CHUNK_SIZE = 4000; // bytes of base64-encoded encrypted data per chunk

/**
 * Compute SHA-256 hex digest of a string.
 */
function sha256(content) {
  return createHash('sha256').update(content, 'utf-8').digest('hex');
}

/**
 * Split a file's content into encrypted, compressed chunks with a manifest.
 *
 * @param {string} filename - Original filename (e.g. "SOUL.md")
 * @param {string} content - Original file content (plaintext)
 * @param {Buffer} encKey - 32-byte encryption key from deriveEncryptionKey()
 * @returns {Array<{ filename: string, content: string }>} Array of documents:
 *   - First element is the manifest: `filename.manifest`
 *   - Remaining elements are chunks: `filename.chunk.0`, `filename.chunk.1`, etc.
 */
export function chunkFile(filename, content, encKey) {
  // 1. Checksum of original content
  const checksum = sha256(content);
  const originalSize = Buffer.byteLength(content, 'utf-8');

  // 2. Compress with gzip
  const compressed = gzipSync(Buffer.from(content, 'utf-8'));
  const compressedSize = compressed.length;

  // 3. Base64-encode the compressed data so encrypt() can handle it as a string
  const compressedB64 = compressed.toString('base64');

  // 4. Encrypt the compressed+base64 payload
  const encrypted = encrypt(compressedB64, encKey);

  // 5. Split encrypted string into chunks of MAX_CHUNK_SIZE
  const chunks = [];
  for (let i = 0; i < encrypted.length; i += MAX_CHUNK_SIZE) {
    chunks.push(encrypted.slice(i, i + MAX_CHUNK_SIZE));
  }

  // 6. Build manifest
  const manifest = {
    originalFilename: filename,
    chunkCount: chunks.length,
    originalSize,
    compressedSize,
    checksum,
    version: 1,
  };

  // 7. Encrypt the manifest
  const manifestEncrypted = encrypt(JSON.stringify(manifest), encKey);

  // 8. Build result array: manifest first, then chunks
  const result = [
    { filename: `${filename}.manifest`, content: manifestEncrypted },
  ];

  for (let i = 0; i < chunks.length; i++) {
    result.push({
      filename: `${filename}.chunk.${i}`,
      content: chunks[i],
    });
  }

  return result;
}

/**
 * Reassemble a file from its manifest and chunk documents.
 *
 * @param {{ filename: string, content: string }} manifestDoc - The manifest document
 * @param {Array<{ filename: string, content: string }>} chunkDocs - The chunk documents
 * @param {Buffer} encKey - 32-byte encryption key from deriveEncryptionKey()
 * @returns {{ filename: string, content: string }} Reassembled original file
 * @throws {Error} If integrity check fails
 */
export function reassembleFile(manifestDoc, chunkDocs, encKey) {
  // 1. Decrypt and parse manifest
  const manifestJson = decrypt(manifestDoc.content, encKey);
  const manifest = JSON.parse(manifestJson);

  // 2. Sort chunks by index (extract index from filename: "name.chunk.N")
  const sorted = [...chunkDocs].sort((a, b) => {
    const idxA = parseInt(a.filename.split('.chunk.').pop(), 10);
    const idxB = parseInt(b.filename.split('.chunk.').pop(), 10);
    return idxA - idxB;
  });

  // Validate chunk count
  if (sorted.length !== manifest.chunkCount) {
    throw new Error(
      `Chunk count mismatch: manifest says ${manifest.chunkCount}, but got ${sorted.length} chunks`
    );
  }

  // 3. Concatenate chunk contents to reconstruct the full encrypted string
  const encrypted = sorted.map(c => c.content).join('');

  // 4. Decrypt → base64 of compressed data
  const compressedB64 = decrypt(encrypted, encKey);

  // 5. Base64 decode → compressed buffer
  const compressed = Buffer.from(compressedB64, 'base64');

  // 6. Decompress gzip → original content
  const originalContent = gunzipSync(compressed).toString('utf-8');

  // 7. Verify SHA-256 checksum
  const checksum = sha256(originalContent);
  if (checksum !== manifest.checksum) {
    throw new Error(
      'Integrity check failed — data may be tampered. ' +
      `Expected checksum ${manifest.checksum}, got ${checksum}`
    );
  }

  return {
    filename: manifest.originalFilename,
    content: originalContent,
  };
}
