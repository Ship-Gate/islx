/**
 * Privacy-Preserving Opt-In Adoption Scorecard & Funnel Telemetry (`packages/telemetry/adoption-funnel.mjs`).
 *
 * Enforces Roadmap §9 guardrails:
 *   1. Strictly OPT-IN (`optIn === true` or `process.env.ISLX_TELEMETRY_OPT_IN === '1'`).
 *      When not opted in, `recordFunnelEvent` is a pure no-op returning `{ recorded: false, reason: 'OPT_IN_REQUIRED' }`.
 *   2. Zero PII, zero source code, zero raw file paths: repository identity is anonymized via
 *      domain-separated SHA-256 (`islx.repo-anon/v1\0` + salt + normalized identifier).
 *   3. North-star filtering: counts distinct non-WholeStack external repositories with >=1 verified
 *      ISLX receipt; excludes demo/sample runs, CI retries, raw downloads, and first-party WholeStack repos.
 *   4. Release halt guardrail: if any event reports `unauthorizedProtectedEffects > 0`, scorecard status
 *      immediately flips to `HALT_RELEASE_CRITICAL_BYPASS`.
 */

import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';

export const FUNNEL_SCHEMA = 'islx.adoption-funnel/v1';

export const VALID_FUNNEL_STAGES = Object.freeze([
  'install_connected', // Successful MCP/CLI client connection (NOT package download)
  'sample_completed', // Completed <=5-min sample workflow
  'verified_receipt', // Independently checkable ISLX verification receipt emitted
  'ci_enabled', // `islx-gate` CI workflow active on repository
  'capability_reused', // Reused a verified .islxpkg capability on a subsequent wave
  'security_incident', // Protected-effect boundary probe or violation report
]);

const FIRST_PARTY_PATTERNS = [
  /^ship-gate\//i,
  /^wholestack/i,
  /\/wholestack/i,
  /jargonaut/i,
  /guardefi/i,
  /vibecheck/i,
  /\/morf\b/i,
  /\/islx(-core|-public|-site)?$/i,
];

export function isFirstPartyRepository(repoIdentifier = '') {
  const norm = String(repoIdentifier || '').trim();
  if (!norm) return false;
  return FIRST_PARTY_PATTERNS.some((re) => re.test(norm));
}

export function anonymizeRepositoryId(repoIdentifier, { salt = 'islx-scorecard-v1' } = {}) {
  const norm = String(repoIdentifier || '')
    .trim()
    .toLowerCase()
    .replace(/\.git$/, '');
  if (!norm) return null;
  return createHash('sha256')
    .update(`islx.repo-anon/v1\0${salt}\0${norm}`, 'utf8')
    .digest('hex')
    .slice(0, 24);
}

export function isTelemetryOptedIn(options = {}) {
  if (typeof options.optIn === 'boolean') return options.optIn;
  return process.env.ISLX_TELEMETRY_OPT_IN === '1';
}

export function createFunnelEvent({
  stage,
  client = 'unknown',
  repoIdentifier = null,
  isSample = false,
  isCiRetry = false,
  receiptVerified = false,
  receiptHash = null,
  timeToFirstReceiptMs = null,
  waveIndex = null,
  billedTokens = null,
  baselineBilledTokens = null,
  falseReuseDetected = false,
  unauthorizedProtectedEffects = 0,
  timestampMs = Date.now(),
  salt = 'islx-scorecard-v1',
} = {}) {
  if (!VALID_FUNNEL_STAGES.includes(stage)) {
    throw new Error(`Unsupported funnel stage "${stage}". Expected one of: ${VALID_FUNNEL_STAGES.join(', ')}`);
  }
  const firstParty = isFirstPartyRepository(repoIdentifier);
  const repoAnonId = repoIdentifier ? anonymizeRepositoryId(repoIdentifier, { salt }) : null;

  return Object.freeze({
    schema: FUNNEL_SCHEMA,
    stage,
    timestampMs: Number(timestampMs),
    client: String(client || 'unknown').slice(0, 32),
    repoAnonId,
    isExternalRepo: Boolean(repoAnonId && !firstParty),
    isFirstPartyDogfood: firstParty,
    isSample: Boolean(isSample),
    isCiRetry: Boolean(isCiRetry),
    receiptVerified: Boolean(receiptVerified),
    receiptHashPrefix: typeof receiptHash === 'string' && /^[a-f0-9]{16,64}$/i.test(receiptHash) ? receiptHash.slice(0, 16) : null,
    timeToFirstReceiptMs: Number.isFinite(timeToFirstReceiptMs) ? Math.max(0, Math.round(timeToFirstReceiptMs)) : null,
    waveIndex: Number.isInteger(waveIndex) ? waveIndex : null,
    billedTokens: Number.isFinite(billedTokens) ? Math.max(0, Math.round(billedTokens)) : null,
    baselineBilledTokens: Number.isFinite(baselineBilledTokens) ? Math.max(0, Math.round(baselineBilledTokens)) : null,
    falseReuseDetected: Boolean(falseReuseDetected),
    unauthorizedProtectedEffects: Math.max(0, Number(unauthorizedProtectedEffects) || 0),
  });
}

export function recordFunnelEvent(eventInput, { logPath, optIn, salt } = {}) {
  if (!isTelemetryOptedIn({ optIn })) {
    return { recorded: false, reason: 'OPT_IN_REQUIRED', event: null };
  }
  if (!logPath || typeof logPath !== 'string') {
    throw new Error('recordFunnelEvent requires an explicit logPath when telemetry opt-in is enabled.');
  }
  const event = createFunnelEvent({ ...eventInput, salt });
  mkdirSync(dirname(logPath), { recursive: true });
  appendFileSync(logPath, `${JSON.stringify(event)}\n`, 'utf8');
  return { recorded: true, reason: null, event };
}

function median(values) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

/**
 * Computes the Roadmap §9 Adoption Scorecard from an array of opt-in funnel events.
 */
export function computeAdoptionScorecard(events = [], { windowEndMs = Date.now() } = {}) {
  const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;
  const DAY_MS = 24 * 60 * 60 * 1000;

  const installClients = new Set();
  const sampleTimesMs = [];
  const firstInstallByRepo = new Map();
  const validExternalReceiptTimestampsByRepo = new Map();
  const weeklyActiveExternalRepos = new Set();
  const ciExternalRepos = new Set();
  const waveReductionPct = [];

  let falseReuseCount = 0;
  let unauthorizedProtectedEffects = 0;
  let excludedInternalDogfoodEvents = 0;
  let excludedSampleOrRetryEvents = 0;

  for (const ev of events) {
    if (!ev || ev.schema !== FUNNEL_SCHEMA) continue;
    unauthorizedProtectedEffects += Number(ev.unauthorizedProtectedEffects) || 0;
    if (ev.falseReuseDetected) falseReuseCount += 1;

    if (ev.stage === 'install_connected' && !ev.isFirstPartyDogfood) {
      installClients.add(`${ev.client}:${ev.repoAnonId || ev.timestampMs}`);
      if (ev.repoAnonId && !firstInstallByRepo.has(ev.repoAnonId)) {
        firstInstallByRepo.set(ev.repoAnonId, ev.timestampMs);
      }
    }

    if (ev.stage === 'sample_completed' && Number.isFinite(ev.timeToFirstReceiptMs)) {
      sampleTimesMs.push(ev.timeToFirstReceiptMs);
    }

    if (ev.isFirstPartyDogfood) {
      excludedInternalDogfoodEvents += 1;
      continue;
    }
    if (ev.isSample || ev.isCiRetry) {
      excludedSampleOrRetryEvents += 1;
      continue;
    }

    if (ev.stage === 'verified_receipt' && ev.receiptVerified && ev.repoAnonId && ev.isExternalRepo) {
      const list = validExternalReceiptTimestampsByRepo.get(ev.repoAnonId) || [];
      list.push(ev.timestampMs);
      validExternalReceiptTimestampsByRepo.set(ev.repoAnonId, list);

      if (windowEndMs - ev.timestampMs <= SEVEN_DAYS_MS && ev.timestampMs <= windowEndMs) {
        weeklyActiveExternalRepos.add(ev.repoAnonId);
      }
    }

    if (ev.stage === 'ci_enabled' && ev.repoAnonId && ev.isExternalRepo) {
      ciExternalRepos.add(ev.repoAnonId);
    }

    if (
      ev.stage === 'capability_reused' &&
      Number.isFinite(ev.billedTokens) &&
      Number.isFinite(ev.baselineBilledTokens) &&
      ev.baselineBilledTokens > 0
    ) {
      const pct = ((ev.baselineBilledTokens - ev.billedTokens) / ev.baselineBilledTokens) * 100;
      waveReductionPct.push(pct);
    }
  }

  let activatedRepos = 0;
  let retainedWeek4Repos = 0;
  for (const [repoId, timestamps] of validExternalReceiptTimestampsByRepo.entries()) {
    const sortedTs = [...timestamps].sort((a, b) => a - b);
    const firstReceiptTs = sortedTs[0];
    const installTs = firstInstallByRepo.get(repoId) ?? firstReceiptTs;
    if (firstReceiptTs - installTs <= SEVEN_DAYS_MS) {
      activatedRepos += 1;
      const hasWeek4 = sortedTs.some(
        (ts) => ts - firstReceiptTs >= 22 * DAY_MS && ts - firstReceiptTs <= 28 * DAY_MS,
      );
      if (hasWeek4) retainedWeek4Repos += 1;
    }
  }

  const medianSampleReceiptMs = median(sampleTimesMs);
  const medianTokenReductionPct = median(waveReductionPct);

  return {
    schema: 'islx.adoption-scorecard-report/v1',
    northStarWeeklyActiveExternalRepos: weeklyActiveExternalRepos.size,
    externalInstallConnections: installClients.size,
    sampleCompletions: sampleTimesMs.length,
    medianTimeToFirstReceiptMs: medianSampleReceiptMs,
    meetsFiveMinuteSampleTarget: medianSampleReceiptMs !== null ? medianSampleReceiptMs <= 300_000 : null,
    activatedExternalRepos: activatedRepos,
    retainedWeek4ExternalRepos: retainedWeek4Repos,
    week4RetentionRatePct: activatedRepos > 0 ? Number(((retainedWeek4Repos / activatedRepos) * 100).toFixed(1)) : null,
    externalCiIntegrations: ciExternalRepos.size,
    medianRepeatedWorkTokenReductionPct:
      medianTokenReductionPct !== null ? Number(medianTokenReductionPct.toFixed(2)) : null,
    falseReuseCount,
    unauthorizedProtectedEffects,
    excludedCounts: {
      internalDogfoodEvents: excludedInternalDogfoodEvents,
      sampleOrCiRetryEvents: excludedSampleOrRetryEvents,
    },
    releaseSafetyStatus:
      unauthorizedProtectedEffects > 0 || falseReuseCount > 0 ? 'HALT_RELEASE_CRITICAL_BYPASS' : 'OK',
  };
}

export function loadAdoptionScorecardFromFile(logPath, options = {}) {
  if (!existsSync(logPath)) {
    return computeAdoptionScorecard([], options);
  }
  const events = readFileSync(logPath, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l));
  return computeAdoptionScorecard(events, options);
}
