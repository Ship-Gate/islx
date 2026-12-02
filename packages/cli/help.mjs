import { existsSync } from 'node:fs';

const WORKFLOW = [
  ['init [directory] [--json]', 'Create an ISLX project with a starter spec and runnable tests.'],
  ['check [file.islx] [--decisions file.json] [--approvals file.json] [--json]', 'Check a spec and see which decisions need your input.'],
  ['test [file.islx] [--cases file.json] [--match text] [--decisions file.json] [--json]', 'Run test cases against your implementation.'],
  ['run [file.islx] [--method name] [--params JSON] [--decisions file.json] [--json]', 'Call an exported function. Inside a project, try islx run add 19 23.'],
  ['build [file.islx] [--targets wasm,rust,typescript,python] [--out dir] [--decisions file.json] [--json]', 'Build WebAssembly or generate Rust, TypeScript, and Python.'],
  ['pr [base] [head] [--repo dir] [--json] [--no-smt] [--approve-by who] [--allow cap,cap] [--no-worktrees]', 'Review a Git branch for TypeScript behavior changes and get inputs to replay.'],
  ['prove [file.islx] [--decisions file.json] [--timeout 5000] [--json]', 'Prove implementation contracts with Z3 and cvc5.'],
  ['doctor [--json]', 'Check this installation and find optional tools.'],
  ['version [--json]', 'Print the installed CLI version.'],
  ['help [command]', 'Show command usage.'],
];

const EXAMPLES = {
  init: 'islx init my-law',
  check: 'islx check',
  test: 'islx test --match negative',
  run: 'islx run add 19 23',
  build: 'islx build',
  pr: 'islx pr',
  prove: 'islx prove',
  doctor: 'islx doctor',
  version: 'islx --version',
};

const ADVANCED = `decisions <file.islx> [--decisions file.json] [--strict] [--json]
challenge <file.islx> [--decisions file.json] [--json]
worlds [--seeds 1000] [--durable] [--file file.islx] [--decisions file.json] [--json]
lens [--out dir] [--file file.islx] [--decisions file.json] [--seeds 64] [--json]
diff <before.islx> <after-patch.json> [--decisions file.json] [--json]
replay <capsule.json> [--realization name] [--json]
genesis [--seeds 1000] [--out artifacts] [--durable] [--json]
codec [--seeds 500] [--file file.islx] [--decisions file.json] [--cmd "..."] [--out dir] [--json]
harden [--seeds 1000] [--json]
resurrect [--domain transfer|codec|vm|all] [--dir dir] [--lang python|rust|ts] [--seeds 500] [--heldout 1000] [--json]
vm [--programs 500] [--file examples/vm.islx] [--decisions examples/vm-decisions.json] [--json]
interop [--seeds 500] [--file examples/codec.islx] [--decisions examples/codec-decisions.json] [--json]
yield [--out dir] [--json]
review-corpus [--seed 2026] [--out dir] [--json]
forge [--out dir] [--json]
wasm [--file examples/wasm-kernels.islx] [--out file.wasm] [--json]
kv [--seeds 100] [--mode v1|v2-patch] [--file examples/kv-reference.islx] [--decisions examples/kv-decisions.json] [--json]
vault [--json]
study-4arm [--dir live-4arm] [--out file.json] [--json]
study-review [--dir live-4arm/review-outputs] [--seed 2026] [--out file.json] [--json]
play [--port 4173] [--check] [--json]
absorb <file.ts|.py|.rs> [--lock-recommended] [--decisions file.json] [--out dir] [--targets rust,typescript,python,wasm] [--json]
mcp [--print-config [--client claude-code|cursor|claude-desktop|antigravity|codex]] [--write-config path] [--json]
evm [<file.islx>] [--upgrade after.islx] [--decisions file.json] [--after-decisions file.json] [--owner-approved] [--out file.sol] [--json]
jargonaut [<file.islx>] [--decisions file.json] [--ability-id id] [--sign] [--out dir] [--json]
wholestack [<file.islx>] [--decisions file.json] [--out dir] [--json]
scale-review [--dir scale-review] [--seed 2027] [--out file.json] [--json]
dogfood [--json]
lsp [--check] [--json]
gate [<before.islx>] [<after.islx>] [--owner-approved] [--evm-upgrade] [--decisions file.json] [--approvals file.json] [--trust-root file.json] [--migration-lock file.json] [--comment-out file] [--no-smt] [--json]
repair <file.islx> [--decisions file.json] [--baseline before.islx] [--portable-proof out.json] [--json]
falsify [--json]
crux "<prompt>" [--repo dir] [--fn name] [--choose option-a,... --approve-by who --out dir]`.split('\n');

const COMMANDS = new Map([
  ...WORKFLOW,
  ...ADVANCED.map((usage) => [usage, null]),
].map(([usage, description]) => [usage.split(' ')[0], { usage, description }]));

function editDistance(from, to) {
  let row = Array.from({ length: to.length + 1 }, (_, i) => i);
  for (const [i, char] of [...from].entries()) {
    const next = [i + 1];
    for (const [j, expected] of [...to].entries()) {
      next.push(Math.min(next[j] + 1, row[j + 1] + 1, row[j] + Number(char !== expected)));
    }
    row = next;
  }
  return row[to.length];
}

export function unknownCommand(command, available) {
  let suggestion;
  let best = 3;
  for (const name of COMMANDS.keys()) {
    if (!available(name) || Math.abs(command.length - name.length) > 2) continue;
    const distance = editDistance(command, name);
    if (distance < best) {
      best = distance;
      suggestion = name;
    }
  }
  const hint = suggestion ? ` Did you mean "islx ${suggestion}"?` : '';
  return `Unknown command "${command}".${hint} Run "islx --help" to list commands.`;
}

const ISLX_BANNER = [
  '  ▀██▀    ███████    ██        ██   ██  ',
  '██ ██ ███ ██ ▄▄▄▄▄██ ██ ██████ ██ █ ██ █',
  '██ ██ ███ ██ ▀▀▀▀▀██ ██ ██████ ██ █ ██ █',
  '██ ██ ███ ███████ ██ ██ ██████ ██ ▀ ██ █',
  '██ ██ ███▄▄▄▄▄ ██ ██ ██ ██████  ▐███▌  █',
  '██ ██ ████████ ██ ██ ██ ██████ ██ ▄ ██ █',
  '██ ██ ████████ ██ ██ ██ ██████ ██ █ ██ █',
  '██ ██ ███▀▀▀▀▀ ██ ██ ██ ██████ ██ █ ██ █',
  '▀ ▄██▄ ▀▀ ███████ ▀▀ ██▄▄▄▄ ▀▀ ██ ▀ ██ ▀',
].join('\n');

export function printCliHelp(io, { version, command, available, compact }) {
  if (command) {
    const entry = COMMANDS.get(command);
    if (!entry) throw new Error(unknownCommand(command, available));
    const lines = [`Usage: islx ${entry.usage}`];
    if (command === 'run') lines.push('       islx run <method> [arguments...] [--json]  (inside a project)');
    if (entry.description) lines.push('', entry.description);
    if (command === 'pr') {
      lines.push('With no refs, review commits since your branch diverged from the default branch. On the default branch, review the latest commit.');
      if (existsSync(new URL('../verified-inference-compiler/src/index.mjs', import.meta.url))) {
        lines.push('Use --vic-registry dir to promote approved, dual-SMT-proven capabilities.');
      }
    }
    if (EXAMPLES[command]) lines.push('', `Example: ${EXAMPLES[command]}`);
    io.log(lines.join('\n'));
    return;
  }

  const lines = [
    ISLX_BANNER,
    '',
    `ISLX version ${version}`,
    '',
    'Usage: islx <command> [options]',
    '',
    'Quickstart',
    '  islx init my-law',
    '  cd my-law',
    '  islx test',
    '  islx run add 19 23',
    '  islx build',
    '',
    'Project commands',
    ...WORKFLOW
      .filter(([usage]) => available(usage.split(' ')[0]))
      .map(([usage, description]) => compact
        ? `  ${usage.split(' ')[0].padEnd(9)}${description}`
        : `  islx ${usage}`),
  ];
  if (!compact) {
    lines.push('', 'More commands', ...ADVANCED
      .filter((usage) => available(usage.split(' ')[0]))
      .map((usage) => `  islx ${usage}`));
  }
  lines.push('', 'Run "islx help <command>" for usage or "islx --help" for all commands.');
  io.log(lines.join('\n'));
}
