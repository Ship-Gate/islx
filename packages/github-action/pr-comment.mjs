import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

function fmtBytes(n) {
  const bytes = Number(n) || 0;
  if (bytes >= 1024) {
    return `${bytes.toLocaleString('en-US')} B (${(bytes / 1024).toFixed(1)} KB)`;
  }
  return `${bytes} B`;
}

function shortHash(hash) {
  if (!hash || typeof hash !== 'string') return 'n/a';
  return hash.slice(0, 12);
}

/**
 * Render a concise, high-signal GitHub Pull Request comment & Job Summary
 * for an ISLX PR Gate evaluation.
 */
export function renderPrCommentMarkdown(gateResult) {
  const verdict = gateResult?.verdict === 'PASS' ? 'PASS' : 'BLOCKED';
  const badgeEmoji = verdict === 'PASS' ? 'PASS' : 'BLOCKED';
  const domain = gateResult?.domain || 'Unknown';
  const version = gateResult?.version ? `v${gateResult.version}` : '';
  const risk = gateResult?.riskClassification || 'single-spec';
  const smtTier = gateResult?.smtTier || gateResult?.smt?.tier || 'CHALLENGER_ONLY';
  const comp = gateResult?.compression || {};
  const ratio = comp.compressionRatio ?? 1;
  const rawBytes = comp.rawDiffBytes ?? 0;
  const semanticBytes = comp.semanticDiffBytes ?? 0;

  const lines = [];
  lines.push(`## ISLX PR Gate — ${badgeEmoji}`);
  lines.push('');
  lines.push(
    `**Domain:** \`${domain}\` ${version ? `(${version}) ` : ''}| **Verdict:** \`${verdict}\` | **Risk:** \`${risk}\` | **Verification Tier:** \`${smtTier}\``
  );
  lines.push('');
  lines.push(
    `> **Semantic Compression Badge:** **${ratio}x** smaller (\`${fmtBytes(rawBytes)}\` raw source/diff -> \`${fmtBytes(semanticBytes)}\` semantic behavioral diff)`
  );
  lines.push('');

  const failures = Array.isArray(gateResult?.failureReasons) ? gateResult.failureReasons : [];
  if (failures.length > 0) {
    lines.push('### Failure Reasons');
    for (const reason of failures) {
      lines.push(`- **BLOCK:** ${reason}`);
    }
    lines.push('');
  }

  lines.push('### Safety Checks');
  lines.push('');
  lines.push('| Check | Status | Details |');
  lines.push('| :--- | :--- | :--- |');

  const compiledOk = Boolean(gateResult?.compiled);
  const afterHash = shortHash(gateResult?.afterGraphHash);
  const beforeHash = gateResult?.beforeGraphHash ? shortHash(gateResult.beforeGraphHash) : null;
  lines.push(
    `| Specification Compile | ${compiledOk ? 'PASS' : 'FAIL'} | ${
      beforeHash ? `baseline \`${beforeHash}\` -> candidate \`${afterHash}\`` : `candidate \`${afterHash}\``
    } |`
  );

  const unresolvedCount = gateResult?.decisions?.unresolvedCount ?? 0;
  const resolvedCount = gateResult?.decisions?.resolvedCount ?? 0;
  lines.push(
    `| Decision Compiler | ${unresolvedCount === 0 && compiledOk ? 'PASS' : 'BLOCK'} | ${resolvedCount} resolved, ${unresolvedCount} unresolved hazard(s) |`
  );

  const loopholes = gateResult?.loopholesFound ?? 0;
  const chPassed = Boolean(gateResult?.challengerPassed);
  const killRate =
    gateResult?.challenger?.mutationKillRate !== undefined && gateResult?.challenger?.mutationKillRate !== null
      ? `${(gateResult.challenger.mutationKillRate * 100).toFixed(1)}% kill rate`
      : 'tier-1 adversarial audit';
  lines.push(
    `| Tier-1 Challenger | ${chPassed && loopholes === 0 ? 'PASS' : 'BLOCK'} | ${loopholes} loophole(s), ${killRate} |`
  );

  const smt = gateResult?.smt || {};
  let smtStatusLabel = 'INFO';
  let smtDetail = smt.badge || smtTier;
  if (smtTier === 'PROVEN_DUAL_SMT') {
    smtStatusLabel = 'PASS';
    smtDetail = `Z3 ${smt.z3Version || ''} + cvc5 ${smt.cvc5Version || ''} (${smt.provenCount}/${smt.totalObligations} PROVEN)`;
  } else if (smtTier === 'FALSIFIED_SMT' || smtTier === 'SOLVER_DISAGREEMENT_FAIL_CLOSED') {
    smtStatusLabel = 'BLOCK';
    smtDetail = `${smtTier} (falsified=${smt.falsifiedCount ?? 0}, disagreements=${smt.disagreementCount ?? 0})`;
  } else if (smtTier === 'CHALLENGER_ONLY') {
    smtStatusLabel = 'CHALLENGER-ONLY';
    smtDetail = smt.badge || 'SMT binaries absent on runner; guarded by Tier-1 Challenger';
  }
  lines.push(`| Dual-Solver SMT | ${smtStatusLabel} | ${smtDetail} |`);

  if (gateResult?.diff) {
    const diffPass =
      risk === 'implementation-only' || (risk === 'approved-policy-change' && Boolean(gateResult.ownerApproved));
    lines.push(
      `| Behavioral Diff | ${diffPass ? 'PASS' : 'BLOCK'} | \`${risk}\` (ownerApproved=${Boolean(gateResult.ownerApproved)}) |`
    );
  }

  if (gateResult?.evmReport) {
    const evm = gateResult.evmReport;
    const evmPass = evm.verdict !== 'NO_SHIP' && evm.storageCompatible;
    lines.push(
      `| GuardeFi EVM Upgrade | ${evmPass ? evm.verdict : 'BLOCK'} | storageCompatible=${evm.storageCompatible}, collisions=${evm.slotCollisions?.length ?? 0}, additions=${evm.storageAdditions?.length ?? 0} |`
    );
  }

  lines.push('');

  if (gateResult?.diff) {
    const d = gateResult.diff;
    lines.push('### Changed Rules, Decisions & Permissions');
    lines.push('');
    lines.push(`- **Certification:** ${d.certificationStatement}`);
    lines.push(`- **Safety Axioms Intact:** ${d.safetyAxiomsChanged?.intact ? 'yes' : 'NO (VIOLATION)'}`);

    const decChanged = d.normativeDecisionsChanged || [];
    if (decChanged.length > 0) {
      lines.push(`- **Decisions Changed (${decChanged.length}):**`);
      for (const item of decChanged) {
        lines.push(
          `  - \`${item.id}\` (${item.changeType}): \`${item.before}\` -> \`${item.after}\` (ownerApproved=${item.ownerApproved})`
        );
      }
    } else {
      lines.push('- **Decisions Changed:** 0');
    }

    const permsChanged = d.permissionsAndAuthorityChanged || [];
    if (permsChanged.length > 0) {
      lines.push(`- **Permissions & Authority Changed (${permsChanged.length}):**`);
      for (const p of permsChanged) {
        lines.push(`  - \`${p.target}\` (${p.changeType})`);
      }
    } else {
      lines.push('- **Permissions & Authority Changed:** 0');
    }

    const cChanged = d.contractsChanged || { added: [], removed: [], modified: [] };
    lines.push(
      `- **Contracts Diff:** +${cChanged.added?.length ?? 0} added / -${cChanged.removed?.length ?? 0} removed / ~${cChanged.modified?.length ?? 0} modified`
    );

    const semChanged = d.effectsAndTransitionsChanged || {};
    lines.push(
      `- **Semantic Diff:** ${semChanged.totalChanged ?? 0} element(s) changed (entities: +${semChanged.entities?.added?.length ?? 0}/-${semChanged.entities?.removed?.length ?? 0}/~${semChanged.entities?.modified?.length ?? 0})`
    );
    lines.push('');
  }

  if (gateResult?.lensMarkdown) {
    const lensBytes = Buffer.byteLength(gateResult.lensMarkdown, 'utf8');
    lines.push('<details>');
    lines.push(`<summary>Collapsible ISLX Lens Report (${fmtBytes(lensBytes)})</summary>`);
    lines.push('');
    lines.push(gateResult.lensMarkdown.trim());
    lines.push('');
    lines.push('</details>');
    lines.push('');
  }

  return `${lines.join('\n').trimEnd()}\n`;
}

/**
 * Write rendered PR comment Markdown to `outputCommentPath` and/or `stepSummaryPath`.
 */
export function writePrCommentOutputs(
  markdown,
  { stepSummaryPath = null, outputCommentPath = null } = {},
) {
  const written = { stepSummaryPath: null, outputCommentPath: null };

  if (typeof outputCommentPath === 'string' && outputCommentPath.trim().length > 0) {
    const absOut = resolve(process.cwd(), outputCommentPath.trim());
    mkdirSync(dirname(absOut), { recursive: true });
    writeFileSync(absOut, markdown, 'utf8');
    written.outputCommentPath = absOut;
  }

  if (typeof stepSummaryPath === 'string' && stepSummaryPath.trim().length > 0) {
    const absSummary = resolve(process.cwd(), stepSummaryPath.trim());
    mkdirSync(dirname(absSummary), { recursive: true });
    if (process.env.GITHUB_STEP_SUMMARY && absSummary === resolve(process.cwd(), process.env.GITHUB_STEP_SUMMARY)) {
      appendFileSync(absSummary, `${markdown}\n`, 'utf8');
    } else {
      writeFileSync(absSummary, markdown, 'utf8');
    }
    written.stepSummaryPath = absSummary;
  }

  return written;
}
