/**
 * scanner.js — Secret scanner for peg-agent.
 *
 * Prevents accidental exposure of sensitive data when writing documents
 * to Dash Platform (which is a public, immutable ledger).
 *
 * Two layers of protection:
 *   1. Filename blocklist — refuses files with names like .env, secrets, etc.
 *   2. Content scanner — regex patterns for private keys, mnemonics, API keys
 */

// ——————————————————————————————————————————————
// Filename blocklist patterns (case-insensitive)
// ——————————————————————————————————————————————
const BLOCKED_FILENAME_PATTERNS = [
  'secret',
  '.env',
  'private_key',
  'private-key',
  'mnemonic',
  'password',
  'token',
  'credential',
  '.key',
  'keystore',
  'wallet.json',
  'seed',
];

// ——————————————————————————————————————————————
// Content patterns
// ——————————————————————————————————————————————
const CONTENT_PATTERNS = [
  {
    name: 'Ethereum/EVM private key',
    // 0x followed by exactly 64 hex chars (possibly in quotes or after whitespace)
    regex: /(?:^|[\s"'=:])0x[0-9a-fA-F]{64}(?:$|[\s"',;])/m,
  },
  {
    name: 'Hex private key (64 chars)',
    // Standalone 64-char hex string (not preceded by 0x)
    regex: /(?:^|[\s"'=:])(?!0x)[0-9a-fA-F]{64}(?:$|[\s"',;])/m,
  },
  {
    name: 'BIP-39 mnemonic phrase (12+ words)',
    // 12 or more lowercase words separated by spaces (common mnemonic pattern)
    regex: /(?:^|[\n\r])[ \t]*(?:[a-z]{3,8}\s+){11,}[a-z]{3,8}[ \t]*(?:$|[\n\r])/m,
  },
  {
    name: 'OpenAI/Stripe secret key (sk-)',
    regex: /sk-[A-Za-z0-9_-]{20,}/,
  },
  {
    name: 'GitHub PAT (ghp_)',
    regex: /ghp_[A-Za-z0-9]{36,}/,
  },
  {
    name: 'GitHub OAuth (gho_)',
    regex: /gho_[A-Za-z0-9]{36,}/,
  },
  {
    name: 'GitHub fine-grained PAT (github_pat_)',
    regex: /github_pat_[A-Za-z0-9_]{22,}/,
  },
  {
    name: 'AWS Access Key (AKIA)',
    regex: /AKIA[0-9A-Z]{16}/,
  },
  {
    name: 'AWS Secret Key pattern',
    regex: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*[A-Za-z0-9/+=]{40}/i,
  },
  {
    name: 'Generic API key assignment',
    regex: /(?:api[_-]?key|apikey|api[_-]?secret)\s*[=:]\s*["']?[A-Za-z0-9_-]{20,}["']?/i,
  },
  {
    name: 'SSH private key',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
  },
  {
    name: 'PGP private key',
    regex: /-----BEGIN PGP PRIVATE KEY BLOCK-----/,
  },
  {
    name: 'Slack token (xox)',
    regex: /xox[bpsar]-[A-Za-z0-9-]{10,}/,
  },
  {
    name: 'Discord bot token',
    regex: /[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}/,
  },
  {
    name: 'WIF private key (Dash/Bitcoin)',
    // Dash mainnet WIF starts with 7 or X, testnet with c or 9
    regex: /(?:^|[\s"'=:])[7Xc9][1-9A-HJ-NP-Za-km-z]{50,51}(?:$|[\s"',;])/m,
  },
];

/**
 * Scan a filename and content for secrets.
 *
 * @param {string} filename - The filename (or path basename) to check
 * @param {string} content - The file content to scan
 * @returns {{ safe: boolean, warnings: string[] }}
 */
export function scanForSecrets(filename, content) {
  const warnings = [];

  // ——— Filename check ———
  const lowerFilename = (filename || '').toLowerCase();
  for (const pattern of BLOCKED_FILENAME_PATTERNS) {
    if (lowerFilename.includes(pattern.toLowerCase())) {
      warnings.push(`Blocked filename pattern: "${pattern}" found in "${filename}"`);
    }
  }

  // ——— Content check ———
  if (content && typeof content === 'string') {
    for (const { name, regex } of CONTENT_PATTERNS) {
      if (regex.test(content)) {
        warnings.push(`Detected ${name} in content`);
      }
    }
  }

  return {
    safe: warnings.length === 0,
    warnings,
  };
}
