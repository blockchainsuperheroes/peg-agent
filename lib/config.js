/**
 * config.js — Persistent config store for peg-agent.
 *
 * Stores mnemonic, identity ID, DPNS name, and network in a JSON file.
 * Default location: ~/.peg-agent/config.json
 */

import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';

const CONFIG_DIR = join(homedir(), '.peg-agent');
const CONFIG_FILE = join(CONFIG_DIR, 'config.json');

function ensureDir() {
  if (!existsSync(CONFIG_DIR)) {
    mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
  }
}

/**
 * Load config from disk. Returns {} if no config exists.
 */
export function loadConfig() {
  try {
    ensureDir();
    if (!existsSync(CONFIG_FILE)) return {};
    return JSON.parse(readFileSync(CONFIG_FILE, 'utf-8'));
  } catch {
    return {};
  }
}

/**
 * Save (merge) config to disk. Preserves existing keys not in `updates`.
 */
export function saveConfig(updates) {
  ensureDir();
  const existing = loadConfig();
  const merged = { ...existing, ...updates };
  writeFileSync(CONFIG_FILE, JSON.stringify(merged, null, 2) + '\n', { mode: 0o600 });
  return merged;
}

/**
 * Get a single config value.
 */
export function getConfig(key) {
  return loadConfig()[key];
}

/**
 * Get the network from config (default: mainnet).
 */
export function getNetwork() {
  return loadConfig().network || 'mainnet';
}

/**
 * Get the config file path (for display to user).
 */
export function getConfigPath() {
  return CONFIG_FILE;
}
