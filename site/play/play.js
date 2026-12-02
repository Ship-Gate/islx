import {
  PRESETS,
  compileInBrowser,
  challengeInBrowser,
  renderLensInBrowser,
  diffInBrowser,
  emitTargetsInBrowser,
  runKernelInBrowser,
  compileAndRunWasmInBrowser,
} from './islx-browser.bundle.js';

const PRESET_ORDER = ['ledger', 'codec', 'vm', 'kv', 'wasmKernels', 'auditVault'];

const KERNEL_SAMPLE_CALLS = {
  ledger: {
    method: 'declarative',
    params: { note: 'IslxLedger preset is declarative-only (use Codec, VM, KV, WasmKernels, or AuditVault for live kernel execution).' },
  },
  codec: {
    method: 'encode',
    params: {
      dataBase64: 'SVNMWAoyLjAgYnJvd3Nlcg==',
    },
  },
  vm: {
    method: 'execute',
    params: {
      // IVM1 header + PUSH 21 + PUSH 2 + MUL + HALT => exitValue "42"
      bytecodeBase64: 'SVZNMQAAAAABAAAAAAAAABUBAAAAAAAAAAISAA==',
      maxFuel: 100,
      overflowPolicy: 'trap-integer-overflow',
      memorySliceLen: 8,
    },
  },
  kv: {
    method: 'put',
    params: {
      key: 'session:alpha',
      value: 'locked-axiom-v2',
      nowMs: 1000,
      ttlMs: 60000,
    },
  },
  wasmKernels: {
    method: 'fib_iter',
    params: [40],
  },
  auditVault: {
    method: 'appendRecord',
    params: {
      id: 'rec-01',
      payloadBase64: 'SVNMWAoyLjAgYXVkaXQ=',
    },
  },
};

const state = {
  presetId: null,
  source: '',
  decisions: {},
  baselineGraph: null,
  compiled: null,
  challenge: null,
  diff: null,
  lens: null,
  targets: null,
  loopholeInjected: false,
  activeTab: 'challenger',
  activeTargetLang: 'rust',
  compileMs: 0,
  challengeMs: 0,
  wasmMeta: null,
  execLogs: [],
};

const el = {
  bundleStatus: document.querySelector('#bundle-status'),
  presetBar: document.querySelector('#preset-bar'),
  activePresetSubtitle: document.querySelector('#active-preset-subtitle'),
  statGraphHash: document.querySelector('#stat-graph-hash'),
  statReadiness: document.querySelector('#stat-readiness'),
  statChallenger: document.querySelector('#stat-challenger'),
  statLatency: document.querySelector('#stat-latency'),
  sourceMetrics: document.querySelector('#source-metrics'),
  editorStateLabel: document.querySelector('#editor-state-label'),
  islxSource: document.querySelector('#islx-source'),
  btnInjectLoophole: document.querySelector('#btn-inject-loophole'),
  btnRestoreContract: document.querySelector('#btn-restore-contract'),
  btnCompileNow: document.querySelector('#btn-compile-now'),
  loopholeBanner: document.querySelector('#loophole-banner'),
  compileErrors: document.querySelector('#compile-errors'),
  axiomSummary: document.querySelector('#axiom-summary'),
  axiomList: document.querySelector('#axiom-list'),
  tabButtons: [...document.querySelectorAll('.tab-btn')],
  tabPanels: [...document.querySelectorAll('.tab-panel')],
  challengerSummary: document.querySelector('#challenger-summary'),
  witnessTableBody: document.querySelector('#witness-table-body'),
  diffSummary: document.querySelector('#diff-summary'),
  diffTableBody: document.querySelector('#diff-table-body'),
  lensStructured: document.querySelector('#lens-structured'),
  lensMarkdown: document.querySelector('#lens-markdown'),
  btnCopyLens: document.querySelector('#btn-copy-lens'),
  targetButtons: [...document.querySelectorAll('[data-target-lang]')],
  targetMeta: document.querySelector('#target-meta'),
  targetCode: document.querySelector('#target-code'),
  btnCopyTarget: document.querySelector('#btn-copy-target'),
  wasmRunnerForm: document.querySelector('#wasm-runner-form'),
  wasmPresetOp: document.querySelector('#wasm-preset-op'),
  kernelParamsGroup: document.querySelector('#kernel-params-group'),
  kernelMethodName: document.querySelector('#kernel-method-name'),
  kernelParamsJson: document.querySelector('#kernel-params-json'),
  btnRunWasm: document.querySelector('#btn-run-wasm'),
  btnRunParity: document.querySelector('#btn-run-parity'),
  wasmModuleMeta: document.querySelector('#wasm-module-meta'),
  wasmSize: document.querySelector('#wasm-size'),
  wasmHex: document.querySelector('#wasm-hex'),
  wasmLatency: document.querySelector('#wasm-latency'),
  wasmExecOutput: document.querySelector('#wasm-exec-output'),
  execLogBody: document.querySelector('#exec-log-body'),
};

function orderedPresets() {
  const keys = Object.keys(PRESETS || {});
  const ordered = PRESET_ORDER.filter((k) => keys.includes(k));
  const extra = keys.filter((k) => !ordered.includes(k));
  return [...ordered, ...extra].map((k) => ({ key: k, ...PRESETS[k] }));
}

function getActivePreset() {
  return PRESETS[state.presetId] || orderedPresets()[0] || null;
}

function extractProgramIr(compiled) {
  return (
    compiled?.executableIr ||
    compiled?.canonicalGraph?.semantic?.executableIr ||
    compiled?.canonicalGraph?.executableIr ||
    null
  );
}

function formatBytes(n) {
  if (typeof n !== 'number' || !Number.isFinite(n)) return '—';
  return `${n.toLocaleString('en-US')} B`;
}

function shortHash(hash) {
  if (!hash) return '—';
  return `${hash.slice(0, 14)}…${hash.slice(-8)}`;
}

function createBadge(text, variant = 'neutral') {
  const span = document.createElement('span');
  span.className = `badge badge-${variant}`;
  span.textContent = text;
  return span;
}

function clearAndAppend(node, child) {
  node.replaceChildren(child);
}

function createCell(label, content) {
  const td = document.createElement('td');
  td.setAttribute('data-label', label);
  if (content instanceof Node) {
    td.appendChild(content);
  } else {
    td.textContent = String(content ?? '—');
  }
  return td;
}

function renderPresets() {
  const presets = orderedPresets();
  el.presetBar.replaceChildren();
  for (const preset of presets) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'preset-btn';
    btn.dataset.presetId = preset.key;
    btn.setAttribute('aria-pressed', String(preset.key === state.presetId));

    const strong = document.createElement('strong');
    strong.textContent = preset.title || preset.key;
    const sub = document.createElement('span');
    sub.textContent = preset.subtitle || preset.id || preset.key;

    btn.append(strong, sub);
    btn.addEventListener('click', () => selectPreset(preset.key));
    el.presetBar.appendChild(btn);
  }
}

function selectPreset(presetId) {
  const preset = PRESETS[presetId];
  if (!preset) return;
  state.presetId = presetId;
  state.source = preset.source || '';
  state.decisions = { ...(preset.decisions || {}) };
  state.loopholeInjected = false;

  const baseCompile = compileInBrowser(preset.source || '', { ...(preset.decisions || {}) });
  state.baselineGraph = baseCompile.canonicalGraph || null;

  el.islxSource.value = state.source;
  el.activePresetSubtitle.textContent = preset.subtitle || preset.title || presetId;

  const sample = KERNEL_SAMPLE_CALLS[presetId] || KERNEL_SAMPLE_CALLS.ledger;
  el.kernelMethodName.value = sample.method;
  el.kernelParamsJson.value = JSON.stringify(sample.params, null, 2);

  for (const btn of el.presetBar.querySelectorAll('.preset-btn')) {
    btn.setAttribute('aria-pressed', String(btn.dataset.presetId === presetId));
  }

  runPipeline();
}

function runPipeline() {
  const sourceText = el.islxSource.value;
  state.source = sourceText;
  const lineCount = sourceText ? sourceText.split(/\r?\n/).length : 0;
  const byteCount = new TextEncoder().encode(sourceText).length;
  el.sourceMetrics.textContent = `${lineCount} lines · ${formatBytes(byteCount)}`;

  const t0 = performance.now();
  const compiled = compileInBrowser(sourceText, { ...state.decisions });
  const t1 = performance.now();
  state.compileMs = Math.round((t1 - t0) * 100) / 100;
  state.compiled = compiled;

  let challenge = null;
  let cMs = 0;
  if (compiled?.canonicalGraph) {
    const c0 = performance.now();
    challenge = challengeInBrowser(compiled.canonicalGraph);
    const c1 = performance.now();
    cMs = Math.round((c1 - c0) * 100) / 100;
  }
  state.challenge = challenge;
  state.challengeMs = cMs;

  if (compiled?.canonicalGraph) {
    state.lens = renderLensInBrowser(compiled.canonicalGraph);
    if (state.baselineGraph) {
      try {
        state.diff = diffInBrowser(state.baselineGraph, compiled.canonicalGraph);
      } catch (err) {
        state.diff = {
          riskClassification: 'unapproved-normative-drift',
          certificationStatement: `Diff computation error: ${err?.message || err}`,
          normativeDecisionsChanged: [],
          permissionsAndAuthorityChanged: [],
          contractsChanged: { added: [], removed: [], modified: [] },
          safetyAxiomsChanged: { added: [], removed: [], modified: [] },
          effectsAndTransitionsChanged: {
            effects: { added: [], removed: [], modified: [] },
            transitions: { added: [], removed: [], modified: [] },
            entities: { added: [], removed: [], modified: [] },
          },
        };
      }
    } else {
      state.diff = null;
    }

    const programIr = extractProgramIr(compiled);
    if (programIr) {
      try {
        state.targets = emitTargetsInBrowser(programIr);
      } catch (err) {
        state.targets = {
          rustSource: `// Target emission error: ${err?.message || err}`,
          tsSource: `// Target emission error: ${err?.message || err}`,
          pySource: `# Target emission error: ${err?.message || err}`,
        };
      }
    } else {
      state.targets = null;
    }
  } else {
    state.lens = null;
    state.diff = null;
    state.targets = null;
  }

  renderTelemetry();
  renderErrorsAndLoophole();
  renderAxioms();
  renderChallenger();
  renderDiff();
  renderLens();
  renderTargets();
}

function renderTelemetry() {
  const compiled = state.compiled;
  const challenge = state.challenge;
  const preset = getActivePreset();

  el.statGraphHash.textContent = compiled?.graphHash ? shortHash(compiled.graphHash) : 'COMPILE_ERROR';
  el.statGraphHash.title = compiled?.graphHash || '';

  const allLocked = Boolean(compiled?.ok && compiled?.allDecisionsResolved);
  const unresolvedCount = (compiled?.hazards || []).filter((h) => !h.resolved && !state.decisions[h.id]).length;

  if (!compiled?.ok) {
    clearAndAppend(el.statReadiness, createBadge('NO_SHIP · COMPILE_ERROR', 'danger'));
  } else if (!allLocked || unresolvedCount > 0) {
    clearAndAppend(el.statReadiness, createBadge(`NO_SHIP · ${unresolvedCount || 'UNRESOLVED'} AXIOM(S)`, 'danger'));
  } else if (challenge && !challenge.passed) {
    clearAndAppend(el.statReadiness, createBadge('NO_SHIP · LOOPHOLE_OPEN', 'danger'));
  } else {
    clearAndAppend(el.statReadiness, createBadge('ALL_DECISIONS_LOCKED', 'ok'));
  }

  if (!challenge) {
    clearAndAppend(el.statChallenger, createBadge('NOT RUN', 'neutral'));
  } else if (challenge.passed) {
    const pct = Math.round((challenge.mutationKillRate ?? 1) * 100);
    clearAndAppend(el.statChallenger, createBadge(`0 LOOPHOLES · ${pct}% KILLED`, 'ok'));
  } else {
    const count = challenge.loopholesFound?.length || 1;
    clearAndAppend(el.statChallenger, createBadge(`${count} LOOPHOLE(S) EXPLOITED`, 'danger'));
  }

  el.statLatency.textContent = `${state.compileMs.toFixed(2)} ms / ${state.challengeMs.toFixed(2)} ms`;

  el.btnRestoreContract.disabled = !state.loopholeInjected && state.source === (preset?.source || '');
  el.btnInjectLoophole.disabled = !preset?.brokenLoopholePatch?.mutateSource;
  el.editorStateLabel.textContent = state.loopholeInjected
    ? 'SPEC LOOPHOLE INJECTED (NO_SHIP)'
    : state.source === (preset?.source || '')
      ? 'Normative baseline'
      : 'Modified live source';
}

function renderErrorsAndLoophole() {
  const compiled = state.compiled;
  const challenge = state.challenge;
  const preset = getActivePreset();

  if (compiled && !compiled.ok && compiled.errors?.length) {
    el.compileErrors.hidden = false;
    el.compileErrors.replaceChildren();
    const title = document.createElement('strong');
    title.textContent = `Compilation Error (${compiled.errors.length})`;
    const p = document.createElement('p');
    p.textContent = compiled.errors.map((e) => e.message || e.code || String(e)).join(' · ');
    el.compileErrors.append(title, p);
  } else {
    el.compileErrors.hidden = true;
  }

  const loopholes = challenge?.loopholesFound || [];
  if (state.loopholeInjected || loopholes.length > 0) {
    el.loopholeBanner.hidden = false;
    el.loopholeBanner.className = loopholes.length > 0 ? 'callout callout-danger' : 'callout callout-warn';
    el.loopholeBanner.replaceChildren();

    const title = document.createElement('strong');
    title.textContent =
      loopholes.length > 0
        ? `Challenger Falsified Spec (${loopholes.length} Exploit${loopholes.length === 1 ? '' : 's'} Synthesized in ${state.challengeMs.toFixed(2)} ms)`
        : 'Loophole Patch Applied';

    const p = document.createElement('p');
    p.className = 'loophole-detail';
    if (loopholes.length > 0) {
      const names = loopholes.map((l) => l.witnessId || l.behavior || 'exploit').join(', ');
      const desc = loopholes[0]?.description || preset?.brokenLoopholePatch?.description || '';
      p.textContent = `Synthesized counter-program(s): ${names}. ${desc}`;
    } else {
      p.textContent = preset?.brokenLoopholePatch?.description || 'Patch injected.';
    }
    el.loopholeBanner.append(title, p);
  } else {
    el.loopholeBanner.hidden = true;
  }
}

function renderAxioms() {
  const hazards = state.compiled?.hazards || [];
  el.axiomSummary.textContent = `${hazards.length} hazard${hazards.length === 1 ? '' : 's'} detected`;
  el.axiomList.replaceChildren();

  if (hazards.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'callout';
    empty.textContent =
      state.compiled?.ok
        ? 'No structural decision hazards triggered for this specification (pure numeric / self-contained contracts).'
        : 'Fix compilation errors to inspect structural Decision Axioms.';
    el.axiomList.appendChild(empty);
    return;
  }

  for (const hazard of hazards) {
    const selected = state.decisions[hazard.id] ?? hazard.selectedOption ?? hazard.resolvedValue ?? null;
    const isResolved = Boolean(selected);

    const card = document.createElement('article');
    card.className = 'axiom-card';
    card.dataset.resolved = String(isResolved);

    const head = document.createElement('div');
    head.className = 'axiom-head';

    const idSpan = document.createElement('span');
    idSpan.className = 'axiom-id';
    idSpan.textContent = hazard.id;

    const badge = createBadge(isResolved ? `LOCKED: ${selected}` : 'UNRESOLVED · NO_SHIP', isResolved ? 'ok' : 'danger');
    head.append(idSpan, badge);

    const title = document.createElement('h4');
    title.className = 'axiom-title';
    title.textContent = hazard.title || hazard.id;

    const reason = document.createElement('p');
    reason.className = 'axiom-reason';
    const behaviors = Array.isArray(hazard.affectedBehaviors) && hazard.affectedBehaviors.length
      ? ` Affected: ${hazard.affectedBehaviors.join(', ')}.`
      : '';
    reason.textContent = `${hazard.reason || ''}${behaviors}`;

    const optsWrap = document.createElement('div');
    optsWrap.className = 'axiom-options';
    optsWrap.setAttribute('role', 'group');
    optsWrap.setAttribute('aria-label', `Options for ${hazard.id}`);

    for (const option of hazard.options || []) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'axiom-opt-btn';
      btn.textContent = option;
      btn.setAttribute('aria-pressed', String(selected === option));
      btn.addEventListener('click', () => {
        state.decisions[hazard.id] = option;
        runPipeline();
      });
      optsWrap.appendChild(btn);
    }

    const clearBtn = document.createElement('button');
    clearBtn.type = 'button';
    clearBtn.className = 'axiom-opt-btn axiom-opt-clear';
    clearBtn.textContent = 'Leave Unresolved';
    clearBtn.setAttribute('aria-pressed', String(!isResolved));
    clearBtn.addEventListener('click', () => {
      delete state.decisions[hazard.id];
      runPipeline();
    });
    optsWrap.appendChild(clearBtn);

    card.append(head, title, reason, optsWrap);
    el.axiomList.appendChild(card);
  }
}

function renderChallenger() {
  const ch = state.challenge;
  el.witnessTableBody.replaceChildren();

  if (!ch) {
    el.challengerSummary.className = 'callout';
    el.challengerSummary.textContent = 'Compile a valid specification to run Challenger witness falsification.';
    return;
  }

  const loopholes = ch.loopholesFound || [];
  const killRate = Math.round((ch.mutationKillRate ?? 0) * 100);
  const fuzzTrials = ch.fuzzAudit?.trials ?? 0;
  el.challengerSummary.className = ch.passed ? 'callout callout-ok' : 'callout callout-danger';
  el.challengerSummary.replaceChildren();
  const strong = document.createElement('strong');
  strong.textContent = ch.passed
    ? `CHALLENGER PASSED · 0 LOOPHOLES · ${killRate}% MUTATION KILL RATE`
    : `CHALLENGER FAILED · ${loopholes.length} LOOPHOLE(S) ACCEPTED BY WEAK CONTRACT`;
  const detail = document.createElement('p');
  detail.textContent = ch.passed
    ? `All ${ch.witnessResults?.length || 0} adversarial degenerate witnesses rejected (${fuzzTrials} fuzz trials) in ${state.challengeMs.toFixed(2)} ms.`
    : `Exploit witness(es) escaped contract: ${loopholes.map((l) => l.witnessId || l.behavior).join(', ')}. Restore normative contract or tighten postconditions.`;
  el.challengerSummary.append(strong, detail);

  for (const w of ch.witnessResults || []) {
    const tr = document.createElement('tr');
    const killed = w.killed !== undefined ? Boolean(w.killed) : !w.acceptedByFullContract;
    const badge = createBadge(killed ? 'KILLED' : 'EXPLOIT ACCEPTED', killed ? 'ok' : 'danger');
    const failedNames = (w.failedClauses || []).map((c) => c.id || c.expression).slice(0, 2).join('; ');
    const detailText = killed
      ? `${w.description || 'Rejected'}${failedNames ? ` (blocked by: ${failedNames})` : ''}`
      : `${w.description || 'Accepted by contract!'} — ${w.suggestedClauses?.[0] || 'Contract fails to reject this degenerate realization.'}`;

    tr.append(
      createCell('Witness', w.id || 'witness'),
      createCell('Behavior', w.behavior || 'domain'),
      createCell('Status', badge),
      createCell('Detail', detailText),
    );
    el.witnessTableBody.appendChild(tr);
  }
}

function renderDiff() {
  const diff = state.diff;
  el.diffTableBody.replaceChildren();

  if (!diff) {
    el.diffSummary.className = 'callout';
    el.diffSummary.textContent = 'No baseline diff available yet.';
    return;
  }

  const risk = String(diff.riskClassification || 'unknown');
  const variant =
    risk === 'implementation-only' || risk === 'approved-policy-change'
      ? 'ok'
      : risk === 'safety-axiom-violation'
        ? 'danger'
        : 'warn';

  el.diffSummary.className = `callout callout-${variant}`;
  el.diffSummary.replaceChildren();
  const title = document.createElement('strong');
  title.textContent = `CLASSIFICATION: ${risk.toUpperCase()}`;
  const stmt = document.createElement('p');
  stmt.className = 'diff-statement';
  stmt.textContent = diff.certificationStatement || '';
  el.diffSummary.append(title, stmt);

  const rows = [];
  for (const d of diff.normativeDecisionsChanged || []) {
    rows.push(['Decision Axiom', d.id, d.changeType, `${d.before ?? 'unresolved'} → ${d.after ?? 'unresolved'}`]);
  }
  const c = diff.contractsChanged || {};
  for (const item of c.added || []) {
    rows.push(['Contract', item.id, 'added', `— → ${item.predicate}`]);
  }
  for (const item of c.removed || []) {
    rows.push(['Contract', item.id, 'removed', `${item.predicate} → —`]);
  }
  for (const item of c.modified || []) {
    rows.push(['Contract', item.id, 'modified', `${item.before} → ${item.after}`]);
  }
  for (const p of diff.permissionsAndAuthorityChanged || []) {
    rows.push(['Permission', p.target, p.changeType, `${JSON.stringify(p.before)} → ${JSON.stringify(p.after)}`]);
  }
  const ax = diff.safetyAxiomsChanged || {};
  for (const a of ax.removed || []) {
    rows.push(['Safety Axiom', a.id, 'removed', `${a.predicate || a.id} → REMOVED`]);
  }

  if (rows.length === 0) {
    const tr = document.createElement('tr');
    tr.append(
      createCell('Category', 'Baseline Match'),
      createCell('Element', 'Graph SHA-256'),
      createCell('Change', 'none'),
      createCell('Before → After', '0 normative or semantic rules modified'),
    );
    el.diffTableBody.appendChild(tr);
    return;
  }

  for (const [cat, elem, change, delta] of rows) {
    const tr = document.createElement('tr');
    const changeVariant = change === 'removed' ? 'danger' : change === 'added' ? 'ok' : 'warn';
    tr.append(
      createCell('Category', cat),
      createCell('Element', elem),
      createCell('Change', createBadge(change, changeVariant)),
      createCell('Before → After', delta),
    );
    el.diffTableBody.appendChild(tr);
  }
}

function renderLens() {
  const graph = state.compiled?.canonicalGraph;
  const lens = state.lens;
  el.lensStructured.replaceChildren();

  if (!graph || !lens) {
    el.lensMarkdown.textContent = 'No valid canonical graph to project through ISLX Lens.';
    return;
  }

  const contracts = graph.normative?.contracts || [];
  const decisions = graph.normative?.decisions?.resolved || {};
  const behaviors = graph.semantic?.behaviors || [];
  const effects = graph.semantic?.effects || [];

  const boxes = [
    {
      title: 'Domain & Contracts',
      items: [
        `Domain: ${graph.semantic?.domain || 'Unknown'} v${graph.semantic?.version || '1.0.0'}`,
        `Contracts: ${contracts.length}`,
        `Entities: ${(graph.semantic?.entities || []).map((e) => e.name).join(', ') || 'none'}`,
        `Behaviors: ${behaviors.map((b) => b.name).join(', ') || 'none'}`,
      ],
    },
    {
      title: 'Locked Decision Axioms',
      items: Object.keys(decisions).length
        ? Object.entries(decisions).map(([k, v]) => `${k} = ${v?.value ?? v}`)
        : ['No decision axioms required'],
    },
    {
      title: 'Effects & Permissions',
      items: [
        `Effects: ${effects.length ? effects.map((e) => (typeof e === 'string' ? e : e.name || JSON.stringify(e))).join(', ') : 'pure'}`,
        `Executable IR: ${graph.semantic?.executableIr ? 'attached' : 'declarative only'}`,
        `Unresolved Hazards: ${(state.compiled?.hazards || []).filter((h) => !state.decisions[h.id]).length}`,
      ],
    },
  ];

  for (const box of boxes) {
    const div = document.createElement('div');
    div.className = 'lens-box';
    const h4 = document.createElement('h4');
    h4.textContent = box.title;
    const ul = document.createElement('ul');
    ul.className = 'lens-list';
    for (const item of box.items) {
      const li = document.createElement('li');
      li.textContent = item;
      ul.appendChild(li);
    }
    div.append(h4, ul);
    el.lensStructured.appendChild(div);
  }

  el.lensMarkdown.textContent = lens.markdown || '';
}

function renderTargets() {
  const lang = state.activeTargetLang;
  for (const btn of el.targetButtons) {
    const active = btn.dataset.targetLang === lang;
    btn.setAttribute('aria-pressed', String(active));
    btn.className = active ? 'btn btn-primary' : 'btn';
  }

  if (lang === 'wasm') {
    const meta = state.wasmMeta;
    if (meta && meta.ok) {
      el.targetMeta.textContent = `Real W3C WebAssembly binary compiled in-browser (${formatBytes(meta.wasmByteLength)}, WebAssembly.validate === true).`;
      el.targetCode.textContent = [
        `// Compiled W3C WebAssembly Module (.wasm)`,
        `// Binary size: ${meta.wasmByteLength} bytes`,
        `// Header / preview hex: ${meta.wasmHexPreview}`,
        `// Latest execution: ${meta.lastCall || 'ready'} => ${meta.result ?? '—'} (${meta.elapsedMs ?? 0} ms)`,
      ].join('\n');
    } else {
      el.targetMeta.textContent = 'Run any Wasm export below or select "WebAssembly Kernels" / "Fault-Tolerant Ledger" / "64-Bit IVM1 VM" to inspect compiled .wasm bytes.';
      el.targetCode.textContent = '// Click "Compile & Run Live" in the Wasm & Kernel panel below to emit and validate .wasm bytecode.';
    }
    return;
  }

  if (!state.targets) {
    el.targetMeta.textContent = 'No executable implementation IR attached to this specification (or compilation failed).';
    el.targetCode.textContent = '// Target emission requires a valid implementation { ... } block.';
    return;
  }

  const map = {
    rust: { label: 'Generated standalone Rust source (deterministic lowering)', code: state.targets.rustSource },
    typescript: { label: 'Generated strict TypeScript source (deterministic lowering)', code: state.targets.tsSource },
    python: { label: 'Generated Python 3 source (deterministic lowering)', code: state.targets.pySource },
  };
  const entry = map[lang] || map.rust;
  el.targetMeta.textContent = entry.label;
  el.targetCode.textContent = entry.code || '// Target emitter returned empty source.';
}

function appendExecLog(entry) {
  state.execLogs.unshift(entry);
  if (state.execLogs.length > 12) state.execLogs.length = 12;
  el.execLogBody.replaceChildren();

  for (const row of state.execLogs) {
    const tr = document.createElement('tr');
    const badge = createBadge(row.validation, row.ok ? 'ok' : 'danger');
    tr.append(
      createCell('Engine', row.engine),
      createCell('Call', row.call),
      createCell('Binary / Validation', badge),
      createCell('Result', row.result),
      createCell('Latency', row.latency),
    );
    el.execLogBody.appendChild(tr);
  }
}

async function getWasmProgramIr() {
  const currentIr = extractProgramIr(state.compiled);
  if (state.presetId === 'wasmKernels' && currentIr) {
    return currentIr;
  }
  const wasmPreset = PRESETS.wasmKernels;
  if (!wasmPreset) return currentIr;
  const compiled = compileInBrowser(wasmPreset.source, { ...(wasmPreset.decisions || {}) });
  return extractProgramIr(compiled);
}

async function runWasmOperation(opSpec) {
  const [, fnName, rawArg] = opSpec.split(':');
  const programIr = await getWasmProgramIr();
  if (!programIr) {
    throw new Error('Wasm ProgramIR unavailable.');
  }

  const args = fnName === 'fill_pattern_bytes' ? [BigInt(rawArg), 7n] : [BigInt(rawArg)];
  const res = await compileAndRunWasmInBrowser(programIr, fnName, args);

  state.wasmMeta = { ...res, lastCall: `${fnName}(${args.join(', ')})` };
  el.wasmSize.textContent = formatBytes(res.wasmByteLength);
  el.wasmHex.textContent = res.wasmHexPreview || '00 61 73 6d';
  el.wasmLatency.textContent = `${Number(res.elapsedMs ?? 0).toFixed(2)} ms`;
  el.wasmModuleMeta.textContent = res.ok ? 'WebAssembly.validate === true' : 'Wasm error';
  el.wasmExecOutput.textContent = res.ok
    ? `${fnName}(${args.join(', ')}) => ${res.result} (binary: ${formatBytes(res.wasmByteLength)}, header: ${res.wasmHexPreview})`
    : `Wasm execution failed: ${(res.errors || []).map((e) => e.message).join('; ') || 'unknown error'}`;

  appendExecLog({
    engine: 'WebAssembly (.wasm)',
    call: `${fnName}(${args.join(', ')})`,
    validation: res.ok ? `${formatBytes(res.wasmByteLength)} · valid` : 'FAILED',
    ok: Boolean(res.ok),
    result: String(res.result ?? res.errors?.[0]?.message ?? '—'),
    latency: `${Number(res.elapsedMs ?? 0).toFixed(2)} ms`,
  });

  if (state.activeTargetLang === 'wasm') renderTargets();
  return res;
}

async function runKernelOperation() {
  const programIr = extractProgramIr(state.compiled);
  if (!programIr) {
    el.wasmExecOutput.textContent = 'This preset is declarative-only (no implementation { ... } block). Select Codec, VM, KV, WasmKernels, or AuditVault to invoke Reference Kernel methods.';
    return;
  }
  const method = el.kernelMethodName.value.trim();
  let params = {};
  const rawJson = el.kernelParamsJson.value.trim();
  if (rawJson) {
    params = JSON.parse(rawJson);
  }
  const normalizedParams = Array.isArray(params) && method === 'fib_iter'
    ? params.map((v) => BigInt(v))
    : params;

  const t0 = performance.now();
  const result = await runKernelInBrowser(
    programIr,
    method,
    normalizedParams,
    async () => ({ ok: true }),
  );
  const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;

  const formatted = typeof result === 'bigint'
    ? result.toString()
    : typeof result === 'object'
      ? JSON.stringify(result)
      : String(result);
  el.wasmLatency.textContent = `${elapsedMs.toFixed(2)} ms`;
  el.wasmModuleMeta.textContent = `Reference Kernel (${state.compiled?.canonicalGraph?.semantic?.domain || state.presetId})`;
  el.wasmExecOutput.textContent = `Kernel.${method}(${rawJson || '{}'}) => ${formatted}`;

  appendExecLog({
    engine: 'ISLX Reference Kernel',
    call: `${method}(...)`,
    validation: 'KERNEL_OK',
    ok: true,
    result: formatted,
    latency: `${elapsedMs.toFixed(2)} ms`,
  });
}

async function runParityCheck() {
  const programIr = await getWasmProgramIr();
  if (!programIr) return;
  const checks = [
    { fn: 'fib_iter', arg: 40n, label: 'fib_iter(40)' },
    { fn: 'fact_rec', arg: 20n, label: 'fact_rec(20)' },
    { fn: 'sieve_primes', arg: 1000n, label: 'sieve_primes(1000)' },
  ];

  const lines = [];
  for (const c of checks) {
    const w = await compileAndRunWasmInBrowser(programIr, c.fn, [c.arg]);
    const k = await runKernelInBrowser(programIr, c.fn, [c.arg]);
    const kVal = typeof k === 'bigint' ? k.toString() : String(k?.value ?? k);
    const match = String(w.result) === kVal;
    lines.push(`${c.label}: wasm=${w.result} kernel=${kVal} match=${match}`);

    state.wasmMeta = { ...w, lastCall: c.label };
    el.wasmSize.textContent = formatBytes(w.wasmByteLength);
    el.wasmHex.textContent = w.wasmHexPreview || '00 61 73 6d';
    el.wasmLatency.textContent = `${Number(w.elapsedMs ?? 0).toFixed(2)} ms`;

    appendExecLog({
      engine: 'Wasm vs Kernel Parity',
      call: c.label,
      validation: match ? 'BIT-EXACT MATCH' : 'MISMATCH',
      ok: match,
      result: String(w.result),
      latency: `${Number(w.elapsedMs ?? 0).toFixed(2)} ms`,
    });
  }
  el.wasmExecOutput.textContent = lines.join(' | ');
  if (state.activeTargetLang === 'wasm') renderTargets();
}

function wireEvents() {
  let debounceTimer = null;
  el.islxSource.addEventListener('input', () => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => runPipeline(), 120);
  });

  el.btnCompileNow.addEventListener('click', () => runPipeline());

  el.btnInjectLoophole.addEventListener('click', () => {
    const preset = getActivePreset();
    if (!preset?.brokenLoopholePatch?.mutateSource) return;
    const mutated = preset.brokenLoopholePatch.mutateSource(preset.source);
    state.loopholeInjected = true;
    el.islxSource.value = mutated;
    runPipeline();
  });

  el.btnRestoreContract.addEventListener('click', () => {
    const preset = getActivePreset();
    if (!preset) return;
    state.loopholeInjected = false;
    state.decisions = { ...(preset.decisions || {}) };
    el.islxSource.value = preset.source;
    runPipeline();
  });

  for (const btn of el.tabButtons) {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('aria-controls');
      state.activeTab = btn.id.replace('tab-', '');
      for (const b of el.tabButtons) {
        b.setAttribute('aria-selected', String(b === btn));
      }
      for (const p of el.tabPanels) {
        p.hidden = p.id !== targetId;
      }
    });
  }

  for (const btn of el.targetButtons) {
    btn.addEventListener('click', () => {
      state.activeTargetLang = btn.dataset.targetLang;
      renderTargets();
    });
  }

  el.btnCopyLens.addEventListener('click', async () => {
    if (navigator.clipboard && el.lensMarkdown.textContent) {
      await navigator.clipboard.writeText(el.lensMarkdown.textContent);
      el.btnCopyLens.textContent = 'Copied!';
      setTimeout(() => { el.btnCopyLens.textContent = 'Copy Lens Markdown'; }, 1400);
    }
  });

  el.btnCopyTarget.addEventListener('click', async () => {
    if (navigator.clipboard && el.targetCode.textContent) {
      await navigator.clipboard.writeText(el.targetCode.textContent);
      el.btnCopyTarget.textContent = 'Copied!';
      setTimeout(() => { el.btnCopyTarget.textContent = 'Copy Target Source'; }, 1400);
    }
  });

  el.wasmPresetOp.addEventListener('change', () => {
    el.kernelParamsGroup.hidden = el.wasmPresetOp.value !== 'kernel:preset';
  });

  el.wasmRunnerForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    el.btnRunWasm.disabled = true;
    try {
      const op = el.wasmPresetOp.value;
      if (op === 'kernel:preset') {
        await runKernelOperation();
      } else {
        await runWasmOperation(op);
      }
    } catch (err) {
      el.wasmExecOutput.textContent = `Execution error: ${err?.message || err}`;
      appendExecLog({
        engine: 'Runtime',
        call: el.wasmPresetOp.value,
        validation: 'ERROR',
        ok: false,
        result: String(err?.message || err),
        latency: '0 ms',
      });
    } finally {
      el.btnRunWasm.disabled = false;
    }
  });

  el.btnRunParity.addEventListener('click', async () => {
    el.btnRunParity.disabled = true;
    try {
      await runParityCheck();
    } catch (err) {
      el.wasmExecOutput.textContent = `Parity check error: ${err?.message || err}`;
    } finally {
      el.btnRunParity.disabled = false;
    }
  });
}

function init() {
  const presets = orderedPresets();
  el.bundleStatus.textContent = `${presets.length} presets loaded · 100% client-side`;
  renderPresets();
  wireEvents();
  if (presets.length > 0) {
    selectPreset(presets[0].key);
  }
}

init();
