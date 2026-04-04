#!/usr/bin/env node

/**
 * chunker.test.js — Unit test for chunker.js
 *
 * Verifies that chunkFile → reassembleFile round-trips correctly,
 * including for content larger than the chunk size limit.
 */

import { chunkFile, reassembleFile } from '../lib/chunker.js';
import { deriveEncryptionKey } from '../lib/crypto.js';

const TEST_MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

function assert(condition, message) {
  if (!condition) {
    console.error(`❌ FAIL: ${message}`);
    process.exit(1);
  }
}

function runTests() {
  const encKey = deriveEncryptionKey(TEST_MNEMONIC);

  // ——— Test 1: Round-trip with large content (>5KB) ———
  console.log('Test 1: Large content round-trip (>5KB)…');
  const largeContent = 'A'.repeat(3000) + '\n🎉 Unicode test: こんにちは世界!\n' + 'B'.repeat(3000);
  assert(Buffer.byteLength(largeContent, 'utf-8') > 5000, 'Test content should be >5KB');

  const chunks = chunkFile('TEST.md', largeContent, encKey);

  // Should have manifest + at least 1 chunk
  assert(chunks.length >= 2, `Expected at least 2 documents (manifest + chunks), got ${chunks.length}`);
  assert(chunks[0].filename === 'TEST.md.manifest', `Manifest filename should be TEST.md.manifest, got ${chunks[0].filename}`);

  // All chunk filenames should follow pattern
  for (let i = 1; i < chunks.length; i++) {
    assert(
      chunks[i].filename === `TEST.md.chunk.${i - 1}`,
      `Chunk ${i - 1} filename should be TEST.md.chunk.${i - 1}, got ${chunks[i].filename}`
    );
  }

  // Reassemble
  const manifestDoc = chunks[0];
  const chunkDocs = chunks.slice(1);
  const result = reassembleFile(manifestDoc, chunkDocs, encKey);

  assert(result.filename === 'TEST.md', `Filename should be TEST.md, got ${result.filename}`);
  assert(result.content === largeContent, 'Reassembled content should match original');

  console.log(`  ✅ Pass — ${chunks.length - 1} chunks created and reassembled`);

  // ——— Test 2: Small content ———
  console.log('Test 2: Small content round-trip…');
  const smallContent = 'Hello, world!';
  const smallChunks = chunkFile('small.txt', smallContent, encKey);

  assert(smallChunks.length >= 2, 'Even small content should have manifest + chunk');

  const smallResult = reassembleFile(smallChunks[0], smallChunks.slice(1), encKey);
  assert(smallResult.content === smallContent, 'Small content should round-trip correctly');

  console.log('  ✅ Pass');

  // ——— Test 3: Integrity check — tampered chunk ———
  console.log('Test 3: Integrity check with tampered data…');
  const chunks3 = chunkFile('tamper.md', largeContent, encKey);
  const manifest3 = chunks3[0];
  const chunkDocs3 = chunks3.slice(1);

  // Tamper with a chunk (replace content entirely — this will cause decrypt to fail,
  // which is also a valid integrity catch)
  let caught = false;
  try {
    const tampered = [...chunkDocs3];
    // Modify the last char of the first chunk content
    tampered[0] = { ...tampered[0], content: tampered[0].content.slice(0, -1) + 'X' };
    reassembleFile(manifest3, tampered, encKey);
  } catch (err) {
    caught = true;
    console.log(`  Caught expected error: ${err.message.slice(0, 80)}…`);
  }
  assert(caught, 'Should throw on tampered data');

  console.log('  ✅ Pass');

  // ——— Test 4: Chunk count mismatch ———
  console.log('Test 4: Chunk count mismatch…');
  let caught4 = false;
  try {
    // Drop a chunk
    reassembleFile(manifest3, chunkDocs3.slice(0, -1), encKey);
  } catch (err) {
    caught4 = true;
    console.log(`  Caught expected error: ${err.message.slice(0, 80)}…`);
  }
  assert(caught4, 'Should throw on chunk count mismatch');

  console.log('  ✅ Pass');

  // ——— Test 5: Shuffled chunks reassemble correctly ———
  console.log('Test 5: Shuffled chunks reassemble correctly…');
  const chunks5 = chunkFile('shuffle.md', largeContent, encKey);
  const chunkDocs5 = chunks5.slice(1);

  // Reverse the chunk order
  const shuffled = [...chunkDocs5].reverse();
  const result5 = reassembleFile(chunks5[0], shuffled, encKey);
  assert(result5.content === largeContent, 'Shuffled chunks should reassemble correctly');

  console.log('  ✅ Pass');

  console.log('\n🎉 All chunker tests passed!');
}

runTests();
