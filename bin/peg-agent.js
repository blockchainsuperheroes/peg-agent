#!/usr/bin/env node

/**
 * peg-agent CLI — PEG.GG Agent Onboarding Tool
 *
 * Commands:
 *   create   — Generate mnemonic, derive keys, guide through identity creation + DPNS name
 *   write    — Submit a document to a data contract
 *   read     — Query documents from a data contract
 *   status   — Check identity balance, keys, and registered names
 *   resolve  — Resolve a .dash name to identity info
 *   contract — Fetch and display a data contract schema
 *
 * Usage:
 *   peg-agent create [--name <dpns-label>] [--network mainnet|testnet]
 *   peg-agent write  --contract <id> --type <docType> --data '{"key":"value"}'
 *   peg-agent read   --contract <id> --type <docType> [--owner <identityId>] [--limit N]
 *   peg-agent status [--identity <id>]
 *   peg-agent resolve <name>
 *   peg-agent contract <id>
 */

import { loadConfig, saveConfig, getNetwork, getConfigPath } from '../lib/config.js';
import { generateNewMnemonic, isValidMnemonic, deriveKeys, publicKeyToAddress } from '../lib/wallet.js';
import { fetchIdentity, getBalanceAndRevision, isNameAvailable, registerDpnsName, resolveDpnsName } from '../lib/identity.js';
import { submitDocument, queryDocuments, getDocument, fetchContract } from '../lib/documents.js';
import { resetSdk } from '../lib/sdk.js';
import { deriveEncryptionKey, encrypt, decrypt, isEncrypted } from '../lib/crypto.js';
import { scanForSecrets } from '../lib/scanner.js';
import { chunkFile, reassembleFile } from '../lib/chunker.js';
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, basename } from 'node:path';

// ——————————————————————————————————————————————
// Argument parsing (minimal, no deps)
// ——————————————————————————————————————————————
function parseArgs(argv) {
  const args = argv.slice(2);
  const command = args[0] && !args[0].startsWith('-') ? args[0] : 'help';
  const positional = [];
  const flags = {};

  for (let i = 1; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      const raw = args[i].slice(2);
      // Support --key=value as well as --key value and bare --key
      const eq = raw.indexOf('=');
      if (eq !== -1) {
        flags[raw.slice(0, eq)] = raw.slice(eq + 1);
        continue;
      }
      const key = raw;
      const next = args[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(args[i]);
    }
  }

  return { command, positional, flags };
}

// ——————————————————————————————————————————————
// Commands
// ——————————————————————————————————————————————

async function cmdCreate(flags) {
  const network = flags.network || getNetwork();
  const config = loadConfig();

  // Step 1: Generate or restore mnemonic
  let mnemonic;
  if (flags.mnemonic) {
    if (!isValidMnemonic(flags.mnemonic)) {
      console.error('❌ Invalid mnemonic phrase.');
      process.exit(1);
    }
    mnemonic = flags.mnemonic;
    console.log('🔑 Using provided mnemonic.');
  } else if (config.mnemonic) {
    mnemonic = config.mnemonic;
    console.log('🔑 Using existing mnemonic from config.');
  } else {
    mnemonic = generateNewMnemonic();
    console.log('🔑 Generated new mnemonic (BACK THIS UP!):\n');
    console.log(`   ${mnemonic}\n`);
  }

  // Step 2: Derive keys
  const keys = deriveKeys(mnemonic, network);
  const fundingAddress = publicKeyToAddress(keys.funding.publicKey, network);

  // Save mnemonic + network
  saveConfig({ mnemonic, network });

  console.log('📋 Key derivation complete:');
  console.log(`   Network:           ${network}`);
  console.log(`   Auth Master key:   ${keys.authMaster.path}`);
  console.log(`   Auth High key:     ${keys.authHigh.path}`);
  console.log(`   Transfer key:      ${keys.transfer.path}`);
  console.log(`   Funding address:   ${fundingAddress}`);
  console.log('');

  // Check if identity already exists in config
  if (config.identityId) {
    console.log(`ℹ️  Identity already configured: ${config.identityId}`);
    console.log('   Use "peg-agent status" to check it.');

    // Try DPNS registration if requested
    if (flags.name) {
      await tryRegisterDpns(flags.name, config.identityId, keys, network);
    }
    return;
  }

  // Guide through identity creation
  console.log('═══════════════════════════════════════════════════════════════');
  console.log('⚡ IDENTITY CREATION — Requires Dash Platform Credits');
  console.log('═══════════════════════════════════════════════════════════════');
  console.log('');
  console.log('Creating a Platform identity requires an "asset lock" — a special');
  console.log('L1 Dash transaction that converts Dash into Platform credits.');
  console.log('');
  console.log('Options:');
  console.log('  1. Use dash-bridge (https://github.com/PastaPastaPasta/dash-bridge)');
  console.log('     to create an asset lock and register the identity in-browser');
  console.log('');
  console.log('  2. If you already have an identity ID, pass it with:');
  console.log('     peg-agent create --identity <YOUR_IDENTITY_ID>');
  console.log('');
  console.log('  3. Someone can send credits to your Platform address');
  console.log('     (bech32m format) once your identity exists');
  console.log('');

  if (flags.identity) {
    // User provided an existing identity ID — validate and save
    const identityId = flags.identity;
    console.log(`🔍 Verifying identity ${identityId}…`);

    try {
      const result = await getBalanceAndRevision(identityId, network);
      if (!result) {
        console.error(`❌ Identity not found on ${network}.`);
        process.exit(1);
      }
      console.log(`✅ Identity found! Balance: ${result.balance} credits, Revision: ${result.revision}`);
      saveConfig({ identityId, network });
      console.log(`💾 Saved to ${getConfigPath()}`);

      // Try DPNS registration if requested
      if (flags.name) {
        await tryRegisterDpns(flags.name, identityId, keys, network);
      }
    } catch (err) {
      console.error(`❌ Error verifying identity: ${err.message}`);
      process.exit(1);
    }
    return;
  }

  console.log('💡 After creating your identity, run:');
  console.log('   peg-agent create --identity <YOUR_IDENTITY_ID>');
  if (flags.name) {
    console.log(`   peg-agent create --identity <ID> --name ${flags.name}`);
  }
}

async function tryRegisterDpns(label, identityId, keys, network) {
  console.log(`\n📛 Checking DPNS name "${label}"…`);
  try {
    const available = await isNameAvailable(label, network);
    if (!available) {
      console.log(`❌ Name "${label}.dash" is already taken.`);
      return;
    }
    console.log(`✅ Name "${label}.dash" is available!`);

    // Register using auth high key (key ID 1, HIGH security level)
    const result = await registerDpnsName(label, identityId, 1, keys.authHigh.wif, network);
    console.log(`🎉 Registered: ${result.fullName}`);
    saveConfig({ dpnsName: result.fullName });
  } catch (err) {
    console.error(`❌ DPNS registration failed: ${err.message}`);
    console.log('   Make sure your identity has sufficient credits.');
  }
}

async function cmdWrite(flags) {
  const config = loadConfig();
  const network = flags.network || getNetwork();

  if (!config.identityId) {
    console.error('❌ No identity configured. Run "peg-agent create" first.');
    process.exit(1);
  }
  if (!config.mnemonic) {
    console.error('❌ No mnemonic in config. Run "peg-agent create" first.');
    process.exit(1);
  }
  if (!flags.contract) {
    console.error('❌ --contract <data-contract-id> is required.');
    process.exit(1);
  }
  if (!flags.type) {
    console.error('❌ --type <document-type> is required.');
    process.exit(1);
  }
  if (!flags.data) {
    console.error('❌ --data \'{"key":"value"}\' is required (JSON string).');
    process.exit(1);
  }

  let data;
  try {
    data = JSON.parse(flags.data);
  } catch {
    console.error('❌ --data must be valid JSON.');
    process.exit(1);
  }

  // --encrypt [field]: encrypt one field value before writing (client-side, AES-256-GCM,
  // key derived from your mnemonic via HKDF). The ciphertext is what lands on Platform —
  // nodes store it but cannot read it. Default field is "content". Pass --encrypt=fieldname
  // to encrypt a different field. Use --encrypt-all to encrypt every string field.
  const encryptField = flags['encrypt'] === true ? 'content'
    : (typeof flags['encrypt'] === 'string' ? flags['encrypt'] : null);
  const encryptAll = flags['encrypt-all'] === true;

  if (encryptField || encryptAll) {
    const encKey = deriveEncryptionKey(config.mnemonic);
    if (encryptAll) {
      for (const k of Object.keys(data)) {
        if (typeof data[k] === 'string') data[k] = encrypt(data[k], encKey);
      }
      console.log('🔒 Encrypted all string fields (AES-256-GCM, key from your mnemonic).');
    } else {
      if (typeof data[encryptField] !== 'string') {
        console.error(`❌ --encrypt: field "${encryptField}" is missing or not a string in --data.`);
        process.exit(1);
      }
      data[encryptField] = encrypt(data[encryptField], encKey);
      console.log(`🔒 Encrypted field "${encryptField}" (AES-256-GCM, key from your mnemonic).`);
    }
  }

  // Pass mnemonic directly — submitDocument auto-matches the correct key
  const signingKeyId = parseInt(flags['key-id'] || '1', 10);

  try {
    const result = await submitDocument(
      flags.contract,
      flags.type,
      config.identityId,
      data,
      config.mnemonic,
      signingKeyId,
      network
    );
    console.log('\n✅ Document submitted:');
    console.log(JSON.stringify(result, null, 2));
    if (encryptField || encryptAll) {
      console.log('\n🔓 To read it back decrypted: peg-agent read --contract '
        + `${flags.contract} --type ${flags.type} --decrypt`);
    }
  } catch (err) {
    console.error(`❌ Write failed: ${err.message}`);
    process.exit(1);
  }
}

async function cmdRead(flags, positional) {
  const network = flags.network || getNetwork();
  const config = loadConfig();

  if (!flags.contract) {
    console.error('❌ --contract <data-contract-id> is required.');
    process.exit(1);
  }
  if (!flags.type) {
    console.error('❌ --type <document-type> is required.');
    process.exit(1);
  }

  // --decrypt: transparently decrypt any base64 AES-GCM fields using your mnemonic key.
  // Fields that aren't encrypted (or use a different key) are left as-is.
  const decryptKey = flags['decrypt'] ? deriveEncryptionKey(config.mnemonic) : null;
  const maybeDecrypt = (doc) => {
    if (!decryptKey || !doc || typeof doc !== 'object') return doc;
    const out = Array.isArray(doc) ? [...doc] : { ...doc };
    for (const k of Object.keys(out)) {
      if (typeof out[k] === 'string' && isEncrypted(out[k])) {
        try { out[k] = decrypt(out[k], decryptKey); } catch { /* leave as-is */ }
      }
    }
    return out;
  };

  // If a document ID is given as positional arg, fetch directly
  if (positional[0]) {
    try {
      const doc = await getDocument(flags.contract, flags.type, positional[0], network);
      if (!doc) {
        console.log('Document not found.');
      } else {
        console.log(JSON.stringify(maybeDecrypt(doc), null, 2));
      }
    } catch (err) {
      console.error(`❌ Read failed: ${err.message}`);
      process.exit(1);
    }
    return;
  }

  // Build where clauses — must use indexed fields only.
  // The agentFile contract has indices on 'filename' (unique) and 'createdAt'.
  // Platform does NOT support $ownerId or $createdAt system properties in where
  // unless the contract schema explicitly indexes them.
  const where = [];
  const orderBy = [];

  if (flags.filename) {
    // Query by specific filename (uses byFilename index)
    where.push(['filename', '==', flags.filename]);
  } else {
    // Query by createdAt index (returns all docs, sorted by time)
    where.push(['createdAt', '>', 0]);
    orderBy.push(['createdAt', 'asc']);
  }

  const limit = parseInt(flags.limit || '20', 10);

  try {
    const docs = await queryDocuments(
      flags.contract,
      flags.type,
      { where: where.length ? where : undefined, orderBy: orderBy.length ? orderBy : undefined, limit },
      network
    );
    if (docs.length === 0) {
      console.log('No documents found.');
    } else {
      console.log(`Found ${docs.length} document(s):\n`);
      for (const doc of docs) {
        console.log(JSON.stringify(maybeDecrypt(doc), null, 2));
        console.log('---');
      }
    }
  } catch (err) {
    console.error(`❌ Read failed: ${err.message}`);
    process.exit(1);
  }
}

async function cmdStatus(flags) {
  const config = loadConfig();
  const network = flags.network || getNetwork();
  const identityId = flags.identity || config.identityId;

  if (!identityId) {
    console.error('❌ No identity configured. Run "peg-agent create" first, or pass --identity <id>.');
    process.exit(1);
  }

  console.log(`🔍 Fetching identity ${identityId} on ${network}…\n`);

  try {
    const identity = await fetchIdentity(identityId, network);
    if (!identity) {
      console.error('❌ Identity not found.');
      process.exit(1);
    }

    const balRev = await getBalanceAndRevision(identityId, network);

    console.log('═══ Identity Status ═══');
    console.log(`  ID:        ${identityId}`);
    console.log(`  Balance:   ${balRev?.balance ?? '?'} credits`);
    console.log(`  Revision:  ${balRev?.revision ?? '?'}`);
    console.log(`  Network:   ${network}`);

    // Show public keys
    const publicKeys = identity.publicKeys;
    if (publicKeys && publicKeys.length > 0) {
      console.log(`  Keys:      ${publicKeys.length}`);
      for (const key of publicKeys) {
        const disabled = key.disabledAt ? ' (DISABLED)' : '';
        console.log(`    [${key.keyId}] ${key.purpose} / ${key.securityLevel} / ${key.keyType}${disabled}`);
      }
    }

    // Show DPNS name if in config
    if (config.dpnsName) {
      console.log(`  DPNS:      ${config.dpnsName}`);
    }

    console.log('');
  } catch (err) {
    console.error(`❌ Status check failed: ${err.message}`);
    process.exit(1);
  }
}

async function cmdResolve(positional) {
  const network = getNetwork();
  const label = positional[0];
  if (!label) {
    console.error('Usage: peg-agent resolve <name>');
    process.exit(1);
  }

  console.log(`🔍 Resolving "${label}.dash" on ${network}…`);
  try {
    const doc = await resolveDpnsName(label, network);
    if (!doc) {
      console.log(`❌ Name "${label}.dash" not found.`);
    } else {
      console.log(JSON.stringify(doc, null, 2));
    }
  } catch (err) {
    console.error(`❌ Resolve failed: ${err.message}`);
    process.exit(1);
  }
}

async function cmdContract(positional, flags) {
  const network = flags.network || getNetwork();
  const contractId = positional[0] || flags.contract;
  if (!contractId) {
    console.error('Usage: peg-agent contract <contract-id>');
    process.exit(1);
  }

  console.log(`🔍 Fetching contract ${contractId} on ${network}…`);
  try {
    const contract = await fetchContract(contractId, network);
    if (!contract) {
      console.log('❌ Contract not found.');
    } else {
      console.log(JSON.stringify(contract, null, 2));
    }
  } catch (err) {
    console.error(`❌ Contract fetch failed: ${err.message}`);
    process.exit(1);
  }
}

// ——————————————————————————————————————————————
// Backup & Restore (with chunking + compression)
// ——————————————————————————————————————————————

const DEFAULT_BACKUP_FILES = ['SOUL.md', 'MEMORY.md', 'AGENTS.md', 'USER.md', 'HEARTBEAT.md', 'TOOLS.md', 'IDENTITY.md'];
const DEFAULT_CONTRACT = '8TLskWt7j2ad3FggXbZtp4EUH5JU82vya374Af5axt4X';

/**
 * Threshold for single-document storage (bytes).
 * If encrypted content exceeds this, we chunk it.
 */
const SINGLE_DOC_THRESHOLD = 3500;

async function cmdBackup(flags) {
  const config = loadConfig();
  const network = flags.network || getNetwork();
  const contractId = flags.contract || config.contractId || DEFAULT_CONTRACT;
  const mnemonic = config.mnemonic;
  const identityId = config.identityId;
  const dir = flags.dir || '.';

  if (!mnemonic || !identityId) {
    console.error('❌ No mnemonic or identity configured. Run "peg-agent create" first.');
    process.exit(1);
  }

  const encKey = deriveEncryptionKey(mnemonic);
  const filenames = flags.files ? flags.files.split(',') : DEFAULT_BACKUP_FILES;

  console.log(`📦 Backing up ${filenames.length} files to Dash Platform (${network})…`);
  console.log(`   Contract: ${contractId}`);
  console.log(`   Identity: ${identityId}\n`);

  let backed = 0, skipped = 0, totalChunks = 0, totalDocs = 0;

  for (const filename of filenames) {
    const filepath = join(dir, filename);
    if (!existsSync(filepath)) {
      console.log(`  ⏭  ${filename} — not found, skipping`);
      skipped++;
      continue;
    }

    const content = readFileSync(filepath, 'utf8');

    // Security scan
    const scan = scanForSecrets(filename, content);
    if (!scan.safe) {
      console.log(`  🚫 ${filename} — BLOCKED (contains secrets)`);
      scan.warnings.forEach(w => console.log(`      ${w}`));
      skipped++;
      continue;
    }

    // Encrypt to check size
    const encrypted = encrypt(content, encKey);
    const encryptedSize = Buffer.byteLength(encrypted, 'utf-8');

    if (encryptedSize <= SINGLE_DOC_THRESHOLD) {
      // ——— Single document (small file) ———
      const data = {
        filename,
        content: encrypted,
        createdAt: Date.now(),
      };

      try {
        const result = await submitDocument(contractId, 'agentFile', identityId, data, mnemonic, 1, network);
        console.log(`  ✅ ${filename} — 🔒 single doc (${encryptedSize}B) → ${result.documentId}`);
        backed++;
        totalDocs++;
      } catch (err) {
        if (err.message.includes('duplicate unique properties')) {
          console.log(`  ⚠️  ${filename} — already exists on-chain (use update when supported)`);
        } else {
          console.log(`  ❌ ${filename} — failed: ${err.message}`);
        }
        skipped++;
      }
    } else {
      // ——— Chunked (large file) ———
      const chunks = chunkFile(filename, content, encKey);
      const manifest = chunks[0];
      const chunkDocs = chunks.slice(1);

      console.log(`  📦 ${filename} — chunking: ${chunkDocs.length} chunks + manifest`);

      let chunkOk = true;

      // Write manifest first
      try {
        const manifestData = {
          filename: manifest.filename,
          content: manifest.content,
          createdAt: Date.now(),
        };
        const mResult = await submitDocument(contractId, 'agentFile', identityId, manifestData, mnemonic, 1, network);
        console.log(`     📋 manifest → ${mResult.documentId}`);
        totalDocs++;
      } catch (err) {
        if (err.message.includes('duplicate unique properties')) {
          console.log(`     ⚠️  manifest already exists on-chain`);
        } else {
          console.log(`     ❌ manifest failed: ${err.message}`);
          chunkOk = false;
        }
      }

      // Write chunks
      for (let i = 0; i < chunkDocs.length && chunkOk; i++) {
        try {
          const chunkData = {
            filename: chunkDocs[i].filename,
            content: chunkDocs[i].content,
            createdAt: Date.now(),
          };
          const cResult = await submitDocument(contractId, 'agentFile', identityId, chunkData, mnemonic, 1, network);
          console.log(`     🧩 chunk.${i} → ${cResult.documentId}`);
          totalChunks++;
          totalDocs++;
        } catch (err) {
          if (err.message.includes('duplicate unique properties')) {
            console.log(`     ⚠️  chunk.${i} already exists on-chain`);
          } else {
            console.log(`     ❌ chunk.${i} failed: ${err.message}`);
            chunkOk = false;
          }
        }
      }

      if (chunkOk) backed++;
      else skipped++;
    }
  }

  // Cost estimate: ~0.5 credits per document state transition (rough estimate)
  const estimatedCost = totalDocs * 0.5;

  console.log(`\n📦 Backup summary:`);
  console.log(`   Files backed up:  ${backed}`);
  console.log(`   Files skipped:    ${skipped}`);
  console.log(`   Total documents:  ${totalDocs} (${totalChunks} chunks)`);
  console.log(`   Est. cost:        ~${estimatedCost.toFixed(1)} credits`);
}

async function cmdRestore(flags) {
  const config = loadConfig();
  const network = flags.network || getNetwork();
  const contractId = flags.contract || config.contractId || DEFAULT_CONTRACT;
  const mnemonic = config.mnemonic;
  const identityId = flags.owner || config.identityId;
  const outDir = flags.out || './restored';

  if (!identityId) {
    console.error('❌ No identity configured. Run "peg-agent create" first, or pass --owner <id>.');
    process.exit(1);
  }

  console.log(`📥 Restoring documents from Dash Platform (${network})…`);
  console.log(`   Identity: ${identityId}`);
  console.log(`   Contract: ${contractId}`);
  console.log(`   Output:   ${outDir}\n`);

  try {
    const docs = await queryDocuments(contractId, 'agentFile', {
      where: [['createdAt', '>', 0]],
      orderBy: [['createdAt', 'asc']],
      limit: parseInt(flags.limit) || 100,
    }, network);

    if (!docs || docs.length === 0) {
      console.log('No documents found.');
      return;
    }

    mkdirSync(outDir, { recursive: true });

    const encKey = mnemonic ? deriveEncryptionKey(mnemonic) : null;

    // Classify documents: manifests, chunks, and regular files
    const manifests = {};   // basename → doc
    const chunks = {};      // basename → [doc, doc, …]
    const singles = {};     // filename → doc

    for (const doc of docs) {
      const props = doc.properties || doc;
      const filename = props.filename;
      if (!filename || !props.content) continue;

      if (filename.endsWith('.manifest')) {
        // Manifest: "SOUL.md.manifest" → base = "SOUL.md"
        const base = filename.replace(/\.manifest$/, '');
        manifests[base] = { filename, content: props.content };
      } else if (filename.includes('.chunk.')) {
        // Chunk: "SOUL.md.chunk.0" → base = "SOUL.md"
        const base = filename.replace(/\.chunk\.\d+$/, '');
        if (!chunks[base]) chunks[base] = [];
        chunks[base].push({ filename, content: props.content });
      } else {
        // Regular single document
        singles[filename] = { filename, content: props.content };
      }
    }

    let restored = 0, failed = 0;
    const integrityResults = [];

    // 1. Restore chunked files (manifest + chunks → reassemble)
    for (const [baseName, manifestDoc] of Object.entries(manifests)) {
      const chunkDocs = chunks[baseName];
      if (!chunkDocs || chunkDocs.length === 0) {
        console.log(`  ⚠️  ${baseName} — manifest found but no chunks, skipping`);
        failed++;
        continue;
      }

      if (!encKey) {
        console.log(`  ⚠️  ${baseName} — no mnemonic, cannot reassemble (encrypted chunks)`);
        failed++;
        continue;
      }

      try {
        const result = reassembleFile(manifestDoc, chunkDocs, encKey);
        const outPath = join(outDir, result.filename);
        writeFileSync(outPath, result.content, 'utf8');
        console.log(`  ✅ ${result.filename} — 🔓 reassembled (${chunkDocs.length} chunks) → ${outPath}`);
        integrityResults.push({ file: result.filename, status: '✅ checksum verified' });
        restored++;
      } catch (err) {
        console.log(`  ❌ ${baseName} — reassembly failed: ${err.message}`);
        integrityResults.push({ file: baseName, status: `❌ ${err.message}` });
        failed++;
      }

      // Remove from singles if also present (shouldn't be, but defensive)
      delete singles[baseName];
    }

    // 2. Restore single documents (decrypt directly)
    for (const [filename, doc] of Object.entries(singles)) {
      // Skip chunk/manifest files that weren't matched (orphans)
      if (filename.endsWith('.manifest') || filename.includes('.chunk.')) continue;

      let content = doc.content;
      let decrypted = false;

      if (encKey) {
        try {
          content = decrypt(content, encKey);
          decrypted = true;
        } catch {
          // Not encrypted or wrong key — use as-is
        }
      }

      const outPath = join(outDir, filename);
      writeFileSync(outPath, content, 'utf8');
      console.log(`  ✅ ${filename} ${decrypted ? '🔓 decrypted' : '📄 plaintext'} → ${outPath}`);
      integrityResults.push({ file: filename, status: decrypted ? '✅ decrypted' : '📄 plaintext' });
      restored++;
    }

    // Summary
    console.log(`\n📥 Restore summary:`);
    console.log(`   Files restored:   ${restored}`);
    if (failed > 0) console.log(`   Files failed:     ${failed}`);

    if (integrityResults.length > 0) {
      console.log(`\n🔐 Integrity status:`);
      for (const r of integrityResults) {
        console.log(`   ${r.status}  ${r.file}`);
      }
    }

    console.log('\n⚠️  SECRETS.md is never stored on-chain. Ask your human.');
  } catch (err) {
    console.error(`❌ Restore failed: ${err.message}`);
    process.exit(1);
  }
}

function showHelp() {
  console.log(`
peg-agent — PEG.GG Agent Onboarding CLI

Commands:
  create    Generate mnemonic + derive keys, configure identity
            --name <label>         Also register a .dash DPNS name
            --identity <id>        Link an existing identity
            --mnemonic "<phrase>"  Restore from backup mnemonic
            --network <net>        mainnet (default) or testnet

  write     Submit a document to a data contract
            --contract <id>        Data contract ID (required)
            --type <name>          Document type name (required)
            --data '<json>'        Document data as JSON (required)
            --key-id <n>           Identity key ID to sign with (default: 1)
            --encrypt[=field]      Encrypt one field before writing (default field:
                                   "content"). AES-256-GCM, key derived from your
                                   mnemonic. Only ciphertext touches Platform.
            --encrypt-all          Encrypt every string field in --data

  read      Query documents from a data contract
            --contract <id>        Data contract ID (required)
            --type <name>          Document type name (required)
            --owner <identityId>   Filter by owner (default: your identity)
            --all                  Query all owners
            --limit <n>            Max results (default: 20)
            --decrypt              Decrypt encrypted fields with your mnemonic key
            [docId]                Fetch specific document by ID

  status    Check identity balance and keys
            --identity <id>        Override configured identity

  resolve   Resolve a .dash DPNS name
            <name>                 Label without .dash suffix

  backup    Encrypt, compress, and upload workspace files to Platform
            --dir <path>           Source directory (default: current dir)
            --contract <id>        Data contract ID (default: agentFile contract)
            --files <list>         Comma-separated filenames
                                   (default: SOUL.md,MEMORY.md,AGENTS.md,USER.md,
                                    HEARTBEAT.md,TOOLS.md,IDENTITY.md)
            Files >3500 bytes after encryption are automatically chunked
            (gzip compressed, split into 4KB chunks with integrity manifest).
            Uses key-id 1 (HIGH) for signing.

  restore   Download, reassemble, and decrypt agent files from Platform
            --out <path>           Output directory (default: ./restored)
            --contract <id>        Data contract ID
            --owner <identityId>   Restore another agent's files
            --limit <n>            Max documents (default: 100)
            Automatically detects and reassembles chunked files.
            Verifies SHA-256 checksums for integrity.

  contract  Fetch and display a data contract schema
            <id>                   Contract ID

Config: ${getConfigPath()}
  `);
}

// ——————————————————————————————————————————————
// Main
// ——————————————————————————————————————————————
async function main() {
  const { command, positional, flags } = parseArgs(process.argv);

  try {
    switch (command) {
      case 'create':
        await cmdCreate(flags);
        break;
      case 'write':
        await cmdWrite(flags);
        break;
      case 'read':
        await cmdRead(flags, positional);
        break;
      case 'status':
        await cmdStatus(flags);
        break;
      case 'resolve':
        await cmdResolve(positional);
        break;
      case 'contract':
        await cmdContract(positional, flags);
        break;
      case 'backup':
        await cmdBackup(flags);
        break;
      case 'restore':
        await cmdRestore(flags);
        break;
      case 'help':
      case '--help':
      case '-h':
        showHelp();
        break;
      default:
        console.error(`Unknown command: ${command}`);
        showHelp();
        process.exit(1);
    }
  } catch (err) {
    console.error(`\n💥 Unexpected error: ${err.message}`);
    if (process.env.DEBUG) console.error(err.stack);
    process.exit(1);
  }

  // SDK keeps connections alive — force exit
  process.exit(0);
}

main();
