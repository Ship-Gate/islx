/**
 * `@ship-gate/crux-engine` — Public SDK Entrypoint
 *
 * Unifies all capabilities of the Post-Diff PR & Crux Engine:
 *   1. Scalar & Structured TypeScript Spec-by-Disagreement (`startCruxSession`, `startStructuredCruxSession`)
 *   2. Field-Aware Impact Severity & CEGIS LLM Self-Repair (`synthesizeCandidatesWithCegisRepair`)
 *   3. Standalone TypeScript & Polyglot Repo Scanning (`scanTypeScriptRepo`, `scanPolyglotRepo`)
 *   4. Post-Git Behavioral + Authority PR Receipts & Real Git Branch Merge Guards
 *      (`generatePostDiffPrReceipt`, `generateGitBranchPrReceipt`, `verifyGitConcurrentBranchMerge`,
 *       `installCruxGitHooks`, `generateCruxGitHubActionYaml`)
 *   5. Zero-Trust Capability Commons & Self-Falsifying Reality Sentinels
 *      (`verifyWasmZeroAmbientAuthority`, `publishProofCarryingPackage`,
 *       `importAndVerifyCapabilityPackage`, `createRealityMonitoredCapability`, `evolveLockFromRealitySeed`)
 *   6. Wave 5 Post-Syntax Paradigm Shifts:
 *      - Single-Draft Silent-Decision X-Ray (`generateSemanticDecisionVariants`, `xraySingleDraftForSilentDecisions`)
 *      - Infinite-Horizon Unbounded Induction & Bisimulation (`proveInductiveInvariantUnbounded`, `proveUnboundedProtocolBisimulation`)
 *      - Bidirectional Law-to-Code Resynthesis (`resynthesizeFromUpdatedLaws`)
 *      - Distributed Multi-Service Choreography Verification (`verifyDistributedChoreography`)
 */

export {
  JS_MAX_SAFE_INT,
  JS_MIN_SAFE_INT,
  UnsupportedCandidateSyntaxError,
  stripTypeScriptAnnotations,
  tokenizeCandidateJs,
  parseCandidateFunction,
  compileAstToSmtTerm,
  emitIslxFromCandidate,
  createSandboxedCandidateEvaluator,
} from './candidate-compiler.mjs';

export {
  CRUX_SEVERITY,
  SEVERITY_WEIGHTS,
  scoreWitnessLegibility,
  shannonEntropyBits,
  classifyDisagreementSeverity,
  buildSafetyAxiomObligations,
  prepareCandidates,
  verifyCandidateSemanticFidelity,
  pruneCandidatesAgainstSafetyAxioms,
  proveEquivalenceOrFindMinimalWitness,
  partitionAndRankCruxes,
  runMutantSufficiencyAudit,
} from './smt-crux-solver.mjs';

export {
  INTENT_FAMILIES,
  synthesizeInterpretationsFromIntent,
  listBuiltinIntentFamilies,
} from './intent-synthesizer.mjs';

export { absorbFileIntoCruxes } from './repo-crux-absorber.mjs';

export {
  extractExportedFunctionsFromTs,
  synthesizeCounterfactualChallengersForTsFunction,
  collectRepoSourceFiles,
  createSampleCommerceTsRepo,
  scanTypeScriptRepo,
  discoverRepoCruxesForIntent,
} from './ts-repo-scanner.mjs';

export {
  CRUX_LOCK_SCHEMA,
  CRUX_REVOCATION_SCHEMA,
  canonicalJson,
  sha256Hex,
  generateCruxSignerKeyPair,
  signCruxPayload,
  verifyCruxSignature,
  revokeCruxLock,
  startCruxSession,
  verifyImplementationAgainstCruxLock,
  diffCandidateImplementations,
} from './law-crystallizer.mjs';

export {
  PR_RECEIPT_SCHEMA,
  extractAuthoritySurface,
  computeAuthorityDelta,
  generatePostDiffPrReceipt,
  renderPostDiffPrMarkdown,
  verifyConcurrentAgentMerge,
} from './post-diff-pr.mjs';

export {
  loadCruxLocksAtGitRef,
  generateGitBranchPrReceipt,
  discoverCrossFilePipelines,
  listConcurrentWorktreeBranches,
  verifyGitConcurrentBranchMerge,
} from './git-vcs-bridge.mjs';

export {
  CRUX_COMMONS_PKG_SCHEMA,
  verifyWasmZeroAmbientAuthority,
  publishProofCarryingPackage,
  importAndVerifyCapabilityPackage,
} from './federated-commons.mjs';

export {
  bumpPatchOrMinorVersion,
  createRealityMonitoredCapability,
  evolveLockFromRealitySeed,
} from './reality-sentinel.mjs';

export {
  smtStringLit,
  extractStructuredTsParamSchema,
  compileStructuredTsCandidate,
} from './structured-ts-compiler.mjs';

export {
  STRUCTURED_CRUX_LOCK_SCHEMA,
  startStructuredCruxSession,
  verifyStructuredTsAgainstLock,
} from './structured-crux-session.mjs';

export { synthesizeCandidatesWithCegisRepair } from './llm-cegis-adapter.mjs';

export {
  installCruxGitHooks,
  generateCruxGitHubActionYaml,
} from './git-hooks-installer.mjs';

export {
  PROTOCOL_CRUX_LOCK_SCHEMA,
  unrollProtocolBmc,
  simulateProtocolTrace,
  startStatefulProtocolCruxSession,
  verifyStatefulProtocolAgainstLock,
} from './stateful-protocol-crux.mjs';

export { runCruxBenchmarkSuite } from './crux-benchmark-suite.mjs';

export {
  findFunctionBodyOpenBrace,
  generateSemanticDecisionVariants,
  xraySingleDraftForSilentDecisions,
} from './universal-boundary-mutator.mjs';

export {
  replaceSmtSymbolsOutsideStrings,
  proveInductiveInvariantUnbounded,
  proveUnboundedProtocolBisimulation,
} from './inductive-prover.mjs';

export { resynthesizeFromUpdatedLaws } from './bidirectional-synthesizer.mjs';

export { verifyDistributedChoreography } from './distributed-choreography.mjs';

export {
  POLYGLOT_EQUIVALENT_VERDICT,
  POLYGLOT_DIVERGENCE_VERDICT,
  transpilePythonFunctionToTs,
  transpileRustFunctionToTs,
  proveCrossLanguageEquivalence,
  collectPolyglotSourceFiles,
  extractFunctionsFromPython,
  extractFunctionsFromRust,
  synthesizeCounterfactualChallengersForPolyglotFunction,
  scanPolyglotRepo,
} from './polyglot-repo-scanner.mjs';

export {
  DECLARATIVE_SQLITE_BRIDGE_SCHEMA,
  validateDeclarativeSqliteBridgeSchema,
  compileDeclarativeSqliteBridgeToRust,
} from './rust-sqlite-schema-codegen.mjs';

export {
  HTTP_CONSTITUTION_SCHEMA,
  validateHttpConstitutionManifest,
  compileDeclarativeHttpConstitution,
} from './http-constitution-codegen.mjs';

