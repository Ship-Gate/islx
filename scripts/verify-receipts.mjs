#!/usr/bin/env node
// Independent receipt verifier. Uses only Node built-in `node:crypto` + `node:fs` and public keys:
// zero Jargonaut or WholeStack imports, zero network.
//
// Usage:
//   node scripts/verify-receipts.mjs <agent-hub-or-vault-dir> [saved-public-key]
//
// Auto-detects:
//   1. Engine Vault directory (`receipts.jsonl` + `receipt-head.json` + `receipt-key.pub` raw Ed25519 base64)
//   2. Agent Hub data directory (`keys/receipt-key.pub.pem` + `projects/*/receipts/heads.jsonl`)
import { createHash, createPublicKey, verify } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const [targetDir, explicitKeyFile] = process.argv.slice(2);
if (!targetDir) {
  console.error('usage: verify-receipts.mjs <vault-or-agent-hub-folder> [public-key-file]');
  process.exit(2);
}

const sha = (s) => createHash('sha256').update(s).digest('hex');
const canon = (v) =>
  v === null || typeof v !== 'object'
    ? JSON.stringify(v) ?? 'null'
    : Array.isArray(v)
      ? '[' + v.map(canon).join(',') + ']'
      : '{' +
        Object.keys(v)
          .filter((k) => v[k] !== undefined)
          .sort()
          .map((k) => JSON.stringify(k) + ':' + canon(v[k]))
          .join(',') +
        '}';

// Convert a raw 32-byte Ed25519 public key (used by Swift CryptoKit Curve25519.Signing.PublicKey) into SPKI DER
function rawEd25519ToPublicKey(rawBase64) {
  const raw = Buffer.from(rawBase64.trim(), 'base64');
  if (raw.length !== 32) throw new Error(`expected 32-byte Ed25519 public key, got ${raw.length}`);
  const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  return createPublicKey({ key: Buffer.concat([spkiPrefix, raw]), format: 'der', type: 'spki' });
}

let bad = 0;
let good = 0;
const report = (where, problem) => {
  if (problem) {
    bad++;
    console.log(`FAIL ${where}: ${problem}`);
  } else {
    good++;
    console.log(`ok   ${where}`);
  }
};

function verifyVaultDir(vaultDir, keyPathOverride) {
  const logFile = join(vaultDir, 'receipts.jsonl');
  const headFile = join(vaultDir, 'receipt-head.json');
  const pubFile = keyPathOverride ?? join(vaultDir, 'receipt-key.pub');

  if (!existsSync(logFile)) {
    if (existsSync(headFile)) report(`${vaultDir}/receipts.jsonl`, 'receipt-head.json exists but receipts.jsonl is missing');
    else report(`${vaultDir}/receipts.jsonl`, null);
    return;
  }
  if (!existsSync(pubFile)) {
    report(`${vaultDir}/receipt-key.pub`, 'missing Vault public key');
    return;
  }

  let pubKey;
  let expectedKeyId;
  try {
    const rawText = readFileSync(pubFile, 'utf8').trim();
    const rawBytes = Buffer.from(rawText, 'base64');
    pubKey = rawEd25519ToPublicKey(rawText);
    expectedKeyId = sha(rawBytes).slice(0, 16);
  } catch (e) {
    report(`${vaultDir}/receipt-key.pub`, `unreadable public key: ${e.message}`);
    return;
  }

  const rawLog = readFileSync(logFile, 'utf8');
  if (rawLog.length > 0 && !rawLog.endsWith('\n')) {
    report(`${vaultDir}/receipts.jsonl`, 'incomplete trailing receipt line (missing newline)');
    return;
  }
  const lines = rawLog.split('\n').filter(Boolean);
  let prev = 'genesis';
  let lastHash = null;
  let problem = null;

  for (let i = 0; i < lines.length; i++) {
    try {
      const outer = JSON.parse(lines[i]);
      const { bodyJSON, hash, sig } = outer;
      if (typeof bodyJSON !== 'string' || typeof hash !== 'string' || typeof sig !== 'string') {
        problem = `entry ${i} malformed envelope`;
        break;
      }
      if (sha(Buffer.from(bodyJSON, 'utf8')) !== hash) {
        problem = `entry ${i} body hash mismatch (edited)`;
        break;
      }
      if (!verify(null, Buffer.from(bodyJSON, 'utf8'), pubKey, Buffer.from(sig, 'base64'))) {
        problem = `entry ${i} invalid Ed25519 signature`;
        break;
      }
      const body = JSON.parse(bodyJSON);
      if (body.seq !== i) {
        problem = `entry ${i} sequence mismatch (expected ${i}, got ${body.seq})`;
        break;
      }
      if (body.prev !== prev) {
        problem = `entry ${i} chain broken (prev mismatch)`;
        break;
      }
      if (body.keyId !== expectedKeyId) {
        problem = `entry ${i} signed by unexpected keyId`;
        break;
      }
      prev = hash;
      lastHash = hash;
    } catch {
      problem = `entry ${i} unreadable JSON`;
      break;
    }
  }

  if (!problem) {
    if (!existsSync(headFile)) {
      problem = 'receipt-head.json missing (truncation cannot be ruled out)';
    } else {
      try {
        const head = JSON.parse(readFileSync(headFile, 'utf8'));
        if (lines.length === 0) {
          problem = 'receipt-head.json present on empty log';
        } else if (head.seq !== lines.length - 1 || head.hash !== lastHash) {
          problem = `tail truncation or head mismatch (head seq=${head.seq}, log last=${lines.length - 1})`;
        }
      } catch {
        problem = 'receipt-head.json unreadable';
      }
    }
  }

  report(`Vault/receipts.jsonl (${lines.length} entries)`, problem);
}

function verifyAgentHubDir(data, keyPathOverride) {
  const pemPath = keyPathOverride ?? join(data, 'keys/receipt-key.pub.pem');
  if (!existsSync(pemPath)) {
    report(`${data}/keys/receipt-key.pub.pem`, 'missing agent-hub public key');
    return;
  }
  const key = createPublicKey(readFileSync(pemPath));
  const projects = existsSync(join(data, 'projects')) ? readdirSync(join(data, 'projects')) : [];
  for (const p of projects) {
    const dir = join(data, 'projects', p, 'receipts');
    if (!existsSync(dir)) continue;
    const latest = new Map();
    let problem = null;
    let prev = '';
    const lines = existsSync(join(dir, 'heads.jsonl'))
      ? readFileSync(join(dir, 'heads.jsonl'), 'utf8').split('\n').filter(Boolean)
      : [];
    lines.forEach((line, i) => {
      if (problem) return;
      try {
        const { hash, sig, ...e } = JSON.parse(line);
        if (e.seq !== i || e.prev !== prev || sha(canon(e)) !== hash) problem = `entry ${i} does not chain`;
        else if (!verify(null, Buffer.from(hash, 'hex'), key, Buffer.from(sig, 'base64'))) problem = `entry ${i} has a bad signature`;
        else {
          prev = hash;
          latest.set(e.taskId, e.head);
        }
      } catch {
        problem = `entry ${i} is unreadable`;
      }
    });
    report(`${p}/heads.jsonl (${lines.length} entries)`, problem);
    const seen = new Set();
    for (const f of readdirSync(dir).filter((n) => n.endsWith('.json') && !n.endsWith('.worktree.json'))) {
      const id = f.slice(0, -5);
      seen.add(id);
      try {
        const r = JSON.parse(readFileSync(join(dir, f), 'utf8'));
        let why = sha(canon(r.body)) !== r.bodyHash ? 'body changed after sealing' : null;
        let link = r.bodyHash;
        r.lifecycle.forEach((e, i) => {
          const { hash, ...rest } = e;
          if (!why && (e.seq !== i || e.prev !== link || sha(canon(rest)) !== hash)) why = `lifecycle entry ${i} does not chain`;
          link = hash;
        });
        if (!why && latest.get(id) !== link) why = latest.has(id) ? 'not the latest sealed state' : 'never sealed';
        const patch = join(dir, `${id}.patch`);
        if (!why && existsSync(patch) && sha(readFileSync(patch)) !== r.body.changes.patchSha256) {
          why = 'stored patch does not match the receipt';
        }
        report(`${p}/${f}`, why);
      } catch {
        report(`${p}/${f}`, 'unreadable');
      }
    }
    for (const id of latest.keys()) {
      if (!seen.has(id)) report(`${p}/${id}.json`, 'sealed receipt is missing');
    }
  }
}

const isVault =
  existsSync(join(targetDir, 'receipts.jsonl')) ||
  existsSync(join(targetDir, 'receipt-key.pub')) ||
  existsSync(join(targetDir, 'receipt-head.json'));
const hasNestedVault = existsSync(join(targetDir, 'Vault/receipts.jsonl')) || existsSync(join(targetDir, 'Vault/receipt-key.pub'));
const isAgentHub = existsSync(join(targetDir, 'projects')) || existsSync(join(targetDir, 'keys/receipt-key.pub.pem'));

if (isVault) verifyVaultDir(targetDir, explicitKeyFile);
if (hasNestedVault) verifyVaultDir(join(targetDir, 'Vault'), explicitKeyFile);
if (isAgentHub) verifyAgentHubDir(targetDir, isVault || hasNestedVault ? undefined : explicitKeyFile);
if (!isVault && !hasNestedVault && !isAgentHub) {
  report(targetDir, 'no Vault or Agent Hub receipt store found');
}

console.log(`${good} ok, ${bad} failed`);
process.exit(bad ? 1 : 0);
