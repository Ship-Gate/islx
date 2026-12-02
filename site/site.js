const matrix = document.querySelector('.matrix');
const matrixResult = document.querySelector('#matrix-result');
const targets = ['Rust', 'TypeScript', 'Python'];
let activeCell;

for (const row of matrix.tBodies[0].rows) {
  for (const [index, cell] of [...row.cells].slice(1).entries()) {
    const marker = cell.firstElementChild;
    const missing = marker.classList.contains('cell-missing');
    const value = missing ? '—' : marker.textContent;
    const task = index < targets.length ? 'Build' : 'Patch';
    const total = task === 'Build' ? 500 : 200;
    const target = targets[index % targets.length];
    const result = missing ? 'target missing' : `${value} of ${total} seeds passed`;
    const label = `Arm ${row.dataset.arm} · ${task} · ${target} · ${result}`;

    const button = document.createElement('button');
    button.type = 'button';
    button.className = marker.className;
    button.textContent = value;
    button.setAttribute('aria-label', label);
    button.setAttribute('aria-controls', matrixResult.id);
    button.addEventListener('click', () => {
      activeCell?.removeAttribute('data-active');
      button.setAttribute('data-active', '');
      activeCell = button;
      matrixResult.textContent = label;
    });
    marker.replaceWith(button);
  }
}

const form = document.querySelector('#wasm-demo');
const select = document.querySelector('#algorithm');
const runButton = form.querySelector('button');
const output = document.querySelector('#wasm-result');
const runPrompt = output.textContent;
const binaryUrl = new URL('./evidence/wasm-kernels.wasm', import.meta.url);
let modulePromise;

const algorithms = {
  fib: { call: 'fib_iter(92)', run: wasm => wasm.fib_iter(92n) },
  fact: { call: 'fact_rec(20)', run: wasm => wasm.fact_rec(20n) },
  crc: {
    call: 'crc32_mem("123456789")',
    run(wasm) {
      const bytes = new TextEncoder().encode('123456789');
      new Uint8Array(wasm.memory.buffer).set(bytes);
      return wasm.crc32_mem(BigInt(bytes.length));
    },
  },
};

async function loadModule() {
  const response = await fetch(binaryUrl);
  if (!response.ok) throw new Error(`Wasm download failed (${response.status})`);
  const { instance } = await WebAssembly.instantiate(await response.arrayBuffer());
  return instance.exports;
}

runButton.disabled = false;
select.addEventListener('change', () => {
  if (!runButton.disabled) output.textContent = runPrompt;
});

form.addEventListener('submit', async event => {
  event.preventDefault();
  const algorithm = algorithms[select.value];
  runButton.disabled = true;
  select.disabled = true;
  output.textContent = 'Running…';
  try {
    modulePromise ??= loadModule().catch(error => {
      modulePromise = undefined;
      throw error;
    });
    const wasm = await modulePromise;
    output.textContent = `${algorithm.call} = ${algorithm.run(wasm)}`;
  } catch {
    output.textContent = 'Unable to run the module. Try again or download the Wasm artifact below.';
  } finally {
    runButton.disabled = false;
    select.disabled = false;
  }
});
