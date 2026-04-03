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
import { deriveEncryptionKey, encrypt, decrypt } from '../lib/crypto.js';
import { scanForSecrets } from '../lib/scanner.js';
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
      const key = args[i].slice(2);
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

  // If a document ID is given as positional arg, fetch directly
  if (positional[0]) {
    try {
      const doc = await getDocument(flags.contract, flags.type, positional[0], network);
      if (!doc) {
        console.log('Document not found.');
      } else {
        console.log(JSON.stringify(doc, null, 2));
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
        console.log(JSON.stringify(doc, null, 2));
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
// Backup & Restore
// ——————————————————————————————————————————————

const DEFAULT_BACKUP_FILES = ['SOUL.md', 'AGENTS.md', 'USER.md', 'MEMORY.md', 'HEARTBEAT.md', 'TOOLS.md', 'IDENTITY.md'];
const DEFAULT_CONTRACT = '8TLskWt7j2ad3FggXbZtp4EUH5JU82vya374Af5axt4X';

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
  const keys = deriveKeys(mnemonic, network);
  const filenames = flags.files ? flags.files.split(',') : DEFAULT_BACKUP_FILES;

  console.log(`📦 Backing up ${filenames.length} files to Dash Platform (${network})…\n`);

  let backed = 0, skipped = 0;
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

    // Encrypt
    const encrypted = flags['no-encrypt'] ? content : encrypt(content, encKey);
    const isEncrypted = !flags['no-encrypt'];

    const data = {
      filename,
      content: encrypted,
      createdAt: Date.now(),
      ...(flags.updatedAt !== undefined ? { updatedAt: Date.now() } : {}),
    };

    try {
      const result = await submitDocument(contractId, 'agentFile', identityId, data, keys.authHigh.wif, 1, network);
      console.log(`  ✅ ${filename} — ${isEncrypted ? '🔒 encrypted' : '🔓 plaintext'} → ${result.documentId}`);
      backed++;
    } catch (err) {
      if (err.message.includes('duplicate unique properties')) {
        console.log(`  ⚠️  ${filename} — already exists on-chain (use update when supported)`);
      } else {
        console.log(`  ❌ ${filename} — failed: ${err.message}`);
      }
      skipped++;
    }
  }

  console.log(`\n📦 Backup complete: ${backed} uploaded, ${skipped} skipped`);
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
      orderBy: [['createdAt', 'asc']],
      limit: parseInt(flags.limit) || 100,
    }, network);

    if (!docs || docs.length === 0) {
      console.log('No documents found.');
      return;
    }

    mkdirSync(outDir, { recursive: true });

    let restored = 0;
    const encKey = mnemonic ? deriveEncryptionKey(mnemonic) : null;

    for (const doc of docs) {
      const props = doc.properties || doc;
      const filename = props.filename;
      let content = props.content;

      if (!filename || !content) continue;

      // Try to decrypt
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
      restored++;
    }

    console.log(`\n📥 Restore complete: ${restored} files written to ${outDir}/`);
    console.log('\n⚠️  Remember: SECRETS.md is never stored on-chain.');
    console.log('   Ask your human to provide credentials separately.');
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

  read      Query documents from a data contract
            --contract <id>        Data contract ID (required)
            --type <name>          Document type name (required)
            --owner <identityId>   Filter by owner (default: your identity)
            --all                  Query all owners
            --limit <n>            Max results (default: 20)
            [docId]                Fetch specific document by ID

  status    Check identity balance and keys
            --identity <id>        Override configured identity

  resolve   Resolve a .dash DPNS name
            <name>                 Label without .dash suffix

  backup    Encrypt and upload workspace files to Platform
            --dir <path>           Source directory (default: current dir)
            --contract <id>        Data contract ID
            --files <list>         Comma-separated filenames (default: SOUL.md,AGENTS.md,etc.)
            --no-encrypt           Store plaintext (not recommended)

  restore   Download and decrypt agent files from Platform
            --out <path>           Output directory (default: ./restored)
            --contract <id>        Data contract ID
            --owner <identityId>   Restore another agent's files
            --limit <n>            Max documents (default: 100)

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
