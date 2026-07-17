#!/usr/bin/env node
/**
 * subdomain_finder_notimeout.js
 * Passive subdomain discovery via crt.sh (Certificate Transparency logs)
 * + active check to see which discovered subdomains respond over HTTP/HTTPS.
 *
 * Node.js port of subdomain_finder_notimeout.py — same behavior:
 *   - No client-side request timeout (waits indefinitely for a response)
 *   - Retries with backoff on 502/503/429/connection errors
 *   - Treats an EMPTY crt.sh result as a possible rate-limit and retries
 *     before accepting it as a genuine "no subdomains found"
 *
 * REQUIREMENTS:
 *   Node.js 18+ (uses the built-in global fetch — no npm install needed)
 *
 * USAGE:
 *   node subdomain_finder_notimeout.js example.com
 *   node subdomain_finder_notimeout.js example.com --threads 30 --retries 15
 *
 * ONLY run this against domains you own or are authorized to test.
 */

'use strict';

const fs = require('fs');

// HTTP status codes worth retrying (transient/server-side issues)
const RETRYABLE_STATUS_CODES = new Set([429, 500, 502, 503, 504]);

// crt.sh throttles repeat/rapid queries. A short cooldown between attempts
// avoids hammering it into returning empty/garbage responses.
const RETRY_BACKOFF_BASE = 5.0; // seconds; grows as BASE * attempt
const RETRY_BACKOFF_MAX = 60.0; // cap so it doesn't grow unbounded

function sleep(seconds) {
  return new Promise((resolve) => setTimeout(resolve, seconds * 1000));
}

async function backoffSleep(attempt) {
  const wait = Math.min(RETRY_BACKOFF_BASE * attempt, RETRY_BACKOFF_MAX);
  console.log(`[*] Waiting ${wait.toFixed(0)}s before retrying (crt.sh rate-limit cooldown)...`);
  await sleep(wait);
}

/**
 * GET a URL with no timeout (waits indefinitely for a response), retrying
 * on connection errors or retryable HTTP status codes (502/503/504/429).
 * A short backoff sleep happens between attempts.
 *
 * Returns the Response object on success, or null if all retries are exhausted.
 */
async function fetchWithRetry(url, headers, maxRetries = 5) {
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    let resp;
    try {
      // No AbortController/timeout wired up -> fetch waits as long as the
      // underlying connection allows, mirroring Python's timeout=None.
      resp = await fetch(url, { headers });
    } catch (e) {
      console.log(`[!] Attempt ${attempt}/${maxRetries} failed (${e.name || 'FetchError'}). Retrying...`);
      await backoffSleep(attempt);
      continue;
    }

    if (RETRYABLE_STATUS_CODES.has(resp.status)) {
      console.log(
        `[!] Attempt ${attempt}/${maxRetries}: got HTTP ${resp.status} ` +
        `(server likely overloaded/rate-limiting). Retrying...`
      );
      await backoffSleep(attempt);
      continue;
    }

    // Success or a non-retryable error (e.g. 404) — return immediately
    return resp;
  }

  console.log(`[!] Giving up after ${maxRetries} attempts.`);
  return null;
}

/**
 * Query crt.sh for certificates issued for *.domain and extract hostnames.
 *
 * crt.sh sometimes responds 200 with an EMPTY array when it's throttling
 * you, rather than an error code — which looks identical to "this domain
 * genuinely has no certs." To tell those apart, an empty result is treated
 * as retryable (with backoff) up to maxRetries times before being
 * accepted as a real "no subdomains found."
 */
async function getSubdomains(domain, maxRetries = 8) {
  const url = `https://crt.sh/?q=%25.${domain}&output=json`;
  const headers = { 'User-Agent': 'Mozilla/5.0' };

  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    console.log(`[*] Querying crt.sh for subdomains of: ${domain} (attempt ${attempt}/${maxRetries}, no timeout)...`);

    const resp = await fetchWithRetry(url, headers, maxRetries);
    if (resp === null) {
      console.log('[!] crt.sh is unreachable or overloaded after multiple retries. Try again in a few minutes.');
      return new Set();
    }

    console.log('HTTP Status:', resp.status);

    if (!resp.ok) {
      console.log(`[!] Error contacting crt.sh: HTTP ${resp.status}`);
      if (attempt < maxRetries) {
        await backoffSleep(attempt);
        continue;
      }
      return new Set();
    }

    let data;
    try {
      data = await resp.json();
    } catch (e) {
      console.log('[!] crt.sh returned invalid JSON (it may be rate-limiting you).');
      if (attempt < maxRetries) {
        await backoffSleep(attempt);
        continue;
      }
      return new Set();
    }

    console.log('Number of records:', data.length);

    if (!data.length) {
      if (attempt < maxRetries) {
        console.log('[!] Got 0 records — likely a rate-limit, not a real empty result. Retrying...');
        await backoffSleep(attempt);
        continue;
      } else {
        console.log('[!] Still 0 records after all retries — treating as a genuine empty result.');
        return new Set();
      }
    }

    const subs = new Set();
    for (const entry of data) {
      const nameValue = entry.name_value || '';
      for (let line of nameValue.split('\n')) {
        line = line.trim().toLowerCase();
        if (line.startsWith('*.')) line = line.slice(2);
        if (line.includes('*')) continue;
        if (line.endsWith(domain)) subs.add(line);
      }
    }

    console.log('Subdomains collected:', subs.size);
    return subs;
  }

  return new Set();
}

/**
 * Try HTTPS then HTTP, with no timeout (waits indefinitely for each attempt).
 * Returns { url, status, scheme } if alive, else null.
 */
async function checkAlive(subdomain, retries = 2) {
  for (const scheme of ['https', 'http']) {
    const url = `${scheme}://${subdomain}`;
    for (let attempt = 0; attempt < retries; attempt++) {
      try {
        const resp = await fetch(url, { redirect: 'follow' });
        return { url, status: resp.status, scheme };
      } catch (e) {
        // Treat all fetch errors the same way the Python version treats
        // ConnectionError: retry this scheme, then fall through to the next.
        continue;
      }
    }
  }
  return null;
}

/**
 * Simple concurrency-limited map, standing in for Python's
 * ThreadPoolExecutor(max_workers=...).
 */
async function runWithConcurrency(items, limit, worker) {
  const results = [];
  let index = 0;

  async function runner() {
    while (index < items.length) {
      const i = index++;
      results[i] = await worker(items[i]);
    }
  }

  const runners = Array.from({ length: Math.min(limit, items.length) }, runner);
  await Promise.all(runners);
  return results;
}

function parseArgs(argv) {
  const args = {
    domain: null,
    threads: 20,
    aliveRetries: 2,
    retries: 8,
  };

  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--threads') args.threads = parseInt(argv[++i], 10);
    else if (a === '--alive-retries') args.aliveRetries = parseInt(argv[++i], 10);
    else if (a === '--retries') args.retries = parseInt(argv[++i], 10);
    else if (a === '--help' || a === '-h') {
      printHelp();
      process.exit(0);
    } else positional.push(a);
  }

  if (positional.length !== 1) {
    printHelp();
    process.exit(1);
  }
  args.domain = positional[0];
  return args;
}

function printHelp() {
  console.log(`Usage: node subdomain_finder_notimeout.js <domain> [options]

Options:
  --threads <n>         Concurrent check "threads" (default: 20)
  --alive-retries <n>   Retry attempts per scheme (http/https) on connection
                         errors during liveness check (default: 2)
  --retries <n>         Max retry attempts for crt.sh on 502/503/429 errors
                         or empty (likely rate-limited) responses (default: 8)
`);
}

async function main() {
  if (typeof fetch !== 'function') {
    console.error('[!] This script requires Node.js 18+ (built-in fetch not found).');
    process.exit(1);
  }

  const args = parseArgs(process.argv.slice(2));
  const domain = args.domain.trim().toLowerCase();

  const subs = await getSubdomains(domain, args.retries);
  if (subs.size === 0) {
    console.log('[!] No subdomains found.');
    process.exit(0);
  }

  const sortedSubs = Array.from(subs).sort();
  const rawFile = `subdomains_raw_${domain}.txt`;
  fs.writeFileSync(rawFile, sortedSubs.join('\n'));
  console.log(`[+] Found ${subs.size} unique subdomains (saved to ${rawFile})`);

  console.log(
    `[*] Checking liveness with ${args.threads} threads ` +
    `(no timeout, retries=${args.aliveRetries})...`
  );

  const results = await runWithConcurrency(sortedSubs, args.threads, async (sub) => {
    const result = await checkAlive(sub, args.aliveRetries);
    if (result) {
      console.log(`[ALIVE][${result.scheme}] ${sub} -> ${result.status}`);
    }
    return result;
  });

  const alive = results
    .filter(Boolean)
    .map((r) => `${r.url} [${r.status}]`)
    .sort();

  const aliveFile = `subdomains_alive_${domain}.txt`;
  fs.writeFileSync(aliveFile, alive.join('\n'));

  console.log(`\n[+] Done. ${alive.length} alive subdomains saved to: ${aliveFile}`);
  console.log('='.repeat(50));
  console.log(`Total Found : ${subs.size}`);
  console.log(`Alive       : ${alive.length}`);
  console.log('='.repeat(50));
}

main().catch((e) => {
  console.error('[!] Fatal error:', e);
  process.exit(1);
});
