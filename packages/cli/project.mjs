import {
  closeSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmdirSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { createKernelInstance } from '../kernel/index.mjs';

const PROJECT_FILE = 'islx.json';
const STARTER = {
  source: 'src/main.islx',
  tests: 'tests/main.test.json',
  targets: ['wasm'],
};

const STARTER_SOURCE = `domain Starter {
  version: "1.0.0"
}

implementation {
  export fn add(a, b)
    requires a >= -1000000n && a <= 1000000n && b >= -1000000n && b <= 1000000n
    ensures result == a + b
  {
    return i64(a) + i64(b);
  }
}
`;

const STARTER_CASES = {
  cases: [
    { name: 'adds two numbers', method: 'add', args: [19, 23], expect: '42' },
    { name: 'adds a negative number', method: 'add', args: [-7, 2], expect: '-5' },
  ],
};

const PROJECT_KEYS = new Set(['source', 'tests', 'targets', 'outDir', 'decisions']);
const jsonFile = (data) => JSON.stringify(data, null, 2) + '\n';
const stat = (path) => lstatSync(path, { throwIfNoEntry: false });
const isRecord = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

function readJson(path, label) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') throw new Error(`${label} file not found: ${path}`);
    throw error;
  }
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Error(`Invalid JSON in ${path}: ${error.message}`);
  }
}

function resolveProjectPath(root, key, path) {
  if (typeof path !== 'string' || !path.trim() || isAbsolute(path)) {
    throw new Error(`${join(root, PROJECT_FILE)} needs a relative path for "${key}".`);
  }
  const absolute = resolve(root, path);
  const nested = relative(root, absolute);
  if (nested === '..' || nested.startsWith(`..${sep}`) || isAbsolute(nested)) {
    throw new Error(`"${key}" in ${join(root, PROJECT_FILE)} must stay inside the project directory.`);
  }
  return absolute;
}

export function findProject(start = process.cwd()) {
  let root = resolve(start);
  while (true) {
    const path = join(root, PROJECT_FILE);
    if (stat(path)) {
      const config = readJson(path, 'Project');
      if (!isRecord(config)) throw new Error(`Expected a JSON object in ${path}.`);
      for (const key of Object.keys(config)) {
        if (!PROJECT_KEYS.has(key)) throw new Error(`Unknown project setting "${key}" in ${path}.`);
      }
      if (config.targets !== undefined && (
        !Array.isArray(config.targets) || !config.targets.length ||
        config.targets.some((target) => typeof target !== 'string' || !target.trim())
      )) {
        throw new Error(`"targets" in ${path} must be a nonempty array of target names.`);
      }
      return {
        source: resolveProjectPath(root, 'source', config.source === undefined ? STARTER.source : config.source),
        tests: config.tests === undefined ? undefined : resolveProjectPath(root, 'tests', config.tests),
        outDir: resolveProjectPath(root, 'outDir', config.outDir === undefined ? 'build' : config.outDir),
        decisions: config.decisions === undefined
          ? undefined
          : resolveProjectPath(root, 'decisions', config.decisions),
        targets: config.targets ?? STARTER.targets,
      };
    }
    const parent = dirname(root);
    if (parent === root) return null;
    root = parent;
  }
}

export function initProject(directory = '.') {
  const root = resolve(directory);
  const files = [
    [STARTER.source, STARTER_SOURCE],
    [STARTER.tests, jsonFile(STARTER_CASES)],
    [PROJECT_FILE, jsonFile(STARTER)],
  ];
  if (!stat(join(root, '.gitignore'))) files.splice(2, 0, ['.gitignore', '/build/\n']);

  for (const [path] of files) {
    if (stat(join(root, path))) throw new Error(`Cannot initialize project: ${join(root, path)} already exists.`);
    const parent = dirname(path);
    const entry = parent === '.' ? null : stat(join(root, parent));
    if (entry && !entry.isDirectory()) {
      throw new Error(`Cannot initialize project: ${join(root, parent)} must be a directory.`);
    }
  }

  const createdFiles = [];
  const createdDirs = [];
  try {
    if (mkdirSync(root, { recursive: true })) createdDirs.push(root);
    for (const [path, contents] of files) {
      const absolute = join(root, path);
      const folder = dirname(absolute);
      if (mkdirSync(folder, { recursive: true })) createdDirs.push(folder);
      const descriptor = openSync(absolute, 'wx');
      try {
        createdFiles.push(absolute);
        writeFileSync(descriptor, contents);
      } finally {
        closeSync(descriptor);
      }
    }
  } catch (error) {
    for (const path of createdFiles.reverse()) {
      try { unlinkSync(path); } catch { /* Preserve the original write error. */ }
    }
    for (const path of createdDirs.reverse()) {
      try { rmdirSync(path); } catch { /* Keep directories with other contents. */ }
    }
    throw error;
  }
  return { directory: root, files: files.map(([path]) => path) };
}

export async function runTestCases(programIr, casesFile, match) {
  const { cases } = readJson(casesFile, 'Tests') ?? {};
  if (!Array.isArray(cases) || !cases.length) {
    throw new Error(`Expected a nonempty "cases" array in ${casesFile}.`);
  }
  const names = new Set();
  for (const [index, testCase] of cases.entries()) {
    if (!isRecord(testCase) || typeof testCase.name !== 'string' || !testCase.name.trim() ||
        typeof testCase.method !== 'string' || !testCase.method.trim()) {
      throw new Error(`${casesFile}: case ${index + 1} needs a name and an exported method.`);
    }
    const { name, args } = testCase;
    if (names.has(name)) throw new Error(`${casesFile}: duplicate test name "${name}".`);
    names.add(name);
    if (args !== undefined && !Array.isArray(args)) {
      throw new Error(`${casesFile}: "${name}" needs an array for "args".`);
    }
    const hasExpected = Object.hasOwn(testCase, 'expect');
    const hasThrows = Object.hasOwn(testCase, 'throws');
    if (hasExpected === hasThrows ||
        (hasThrows && (typeof testCase.throws !== 'string' || !testCase.throws.trim()))) {
      throw new Error(`${casesFile}: "${name}" needs either "expect" or a nonempty "throws" message.`);
    }
  }
  const selected = match ? cases.filter(({ name }) => name.includes(match)) : cases;
  if (!selected.length) throw new Error(`No test names in ${casesFile} matched "${match}".`);
  const exports = new Map(programIr.functions.filter((fn) => fn.exported).map((fn) => [fn.name, fn]));
  const results = [];
  for (const { name, method, args = [], expect, throws } of selected) {
    const fn = exports.get(method);
    const outcome = { name, method, ok: false, ...(throws ? { expectedError: throws } : { expected: expect }) };
    if (!fn || fn.params.length !== args.length) {
      outcome.error = fn
        ? `${method} expects ${fn.params.length} argument(s), got ${args.length}.`
        : `Unknown exported method "${method}".`;
    } else {
      const kernel = createKernelInstance(programIr);
      await kernel.reset({});
      let actual;
      try {
        actual = await kernel.callArgs(method, args);
      } catch (error) {
        outcome.error = error?.message || String(error);
        outcome.ok = Boolean(throws && outcome.error.includes(throws));
      }
      if (!Object.hasOwn(outcome, 'error')) {
        outcome.actual = JSON.parse(JSON.stringify(actual, (_, value) => typeof value === 'bigint' ? String(value) : value));
        outcome.ok = !throws && isDeepStrictEqual(outcome.actual, expect);
      }
    }
    results.push(outcome);
  }
  const passed = results.filter(({ ok }) => ok).length;
  return { ok: passed === results.length, passed, failed: results.length - passed, results };
}
