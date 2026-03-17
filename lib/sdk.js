/**
 * sdk.js — Thin wrapper around @dashevo/evo-sdk.
 *
 * Handles:
 *   - SDK initialization (mainnet trusted mode, auto-discovery)
 *   - Connection management with retry
 *   - Clean singleton lifecycle
 */

import { EvoSDK } from '@dashevo/evo-sdk';

let _sdk = null;
let _connecting = null;

/**
 * Get a connected EvoSDK instance (singleton, auto-reconnects).
 */
export async function getSdk(network = 'mainnet') {
  if (_sdk) return _sdk;

  // Deduplicate concurrent connect calls
  if (_connecting) return _connecting;

  _connecting = (async () => {
    const sdk = network === 'mainnet'
      ? EvoSDK.mainnetTrusted({ settings: { timeoutMs: 15000 } })
      : EvoSDK.testnetTrusted({ settings: { timeoutMs: 15000 } });

    console.log(`[peg-agent] Connecting to ${network} via evo-sdk auto-discovery…`);
    await sdk.connect();
    console.log(`[peg-agent] Connected.`);

    _sdk = sdk;
    _connecting = null;
    return sdk;
  })();

  return _connecting;
}

/**
 * Reset the singleton (useful after errors).
 */
export function resetSdk() {
  _sdk = null;
  _connecting = null;
}

/**
 * Retry helper — retries fn up to `retries` times with exponential backoff.
 */
export async function withRetry(fn, { retries = 3, delayMs = 2000 } = {}) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await fn();
    } catch (err) {
      if (attempt > retries) throw err;
      const wait = delayMs * Math.pow(2, attempt - 1);
      console.log(`[peg-agent] Attempt ${attempt} failed: ${err.message || err}. Retrying in ${wait}ms…`);
      await new Promise(r => setTimeout(r, wait));
    }
  }
}
