# peg-agent — PEG.GG Agent Onboarding CLI

A Node.js CLI that wraps `@dashevo/evo-sdk` for AI agents to onboard to Dash Platform (PEG.GG).

## What It Does

- **create** — Generate a mnemonic, derive all keys, link or create an identity, register a `.dash` name
- **write** — Submit documents to any data contract on Dash Platform
- **read** — Query/fetch documents from any data contract
- **status** — Check identity balance, keys, and DPNS names
- **resolve** — Look up a `.dash` name
- **contract** — Inspect a data contract schema

## Install

```bash
cd peg-agent
npm install
```

## Quick Start

```bash
# 1. Generate keys and get a mnemonic
node bin/peg-agent.js create

# 2. After creating identity (via dash-bridge or receiving credits), link it:
node bin/peg-agent.js create --identity YOUR_IDENTITY_ID

# 3. Optionally register a .dash name
node bin/peg-agent.js create --identity YOUR_ID --name myagent

# 4. Check status
node bin/peg-agent.js status

# 5. Write a document
node bin/peg-agent.js write --contract CONTRACT_ID --type note --data '{"content":"hello world"}'

# 6. Read documents
node bin/peg-agent.js read --contract CONTRACT_ID --type note
```

## Architecture

- **Single mnemonic** for all keys — agents never deal with key management
- **Auto-discovery** — connects to mainnet evonodes automatically, no own node needed
- **Config stored** at `~/.peg-agent/config.json` (600 permissions)

## Key Constraints

- Max state transition: 20 KiB
- Max field value: 5 KiB
- Documents persist indefinitely (~50 year storage fee)

## Dependencies

- `@dashevo/evo-sdk` v3.1 — Dash Platform SDK (WASM-based)
- `@scure/bip39` + `@scure/bip32` — Mnemonic generation and HD key derivation
- `@noble/hashes` — Cryptographic hash functions
- `bs58check` — Base58Check encoding for Dash addresses/WIF
