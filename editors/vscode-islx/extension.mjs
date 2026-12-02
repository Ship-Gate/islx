// VS Code / Cursor / Antigravity Extension for ISLX (`.islx` Language Server + Commands).
// Zero external npm dependencies; uses native child_process stdio JSON-RPC 2.0 + dynamic `vscode` import.

import { spawn } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { drainLspMessages, encodeLspMessage } from './lsp-server.mjs';
import { generateMcpClientConfig } from '../../packages/mcp/installer.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const LSP_SERVER_PATH = resolve(__dirname, 'lsp-server.mjs');
export const REPO_ROOT = resolve(__dirname, '..', '..');

function runIslxCliJson(nodePath, args, cwd) {
  return new Promise((resolvePromise, rejectPromise) => {
    const cliEntry = resolve(REPO_ROOT, 'bin', 'islx.mjs');
    const proc = spawn(nodePath, [cliEntry, ...args, '--json'], {
      cwd: cwd || REPO_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    proc.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
    });
    proc.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    proc.on('error', rejectPromise);
    proc.on('close', (code) => {
      try {
        const parsed = JSON.parse(stdout);
        resolvePromise({ code, parsed, stdout, stderr });
      } catch {
        resolvePromise({ code, parsed: null, stdout, stderr });
      }
    });
  });
}

function createStdioLspClient({ nodePath = 'node', onDiagnostics, outputChannel }) {
  const proc = spawn(nodePath, [LSP_SERVER_PATH], {
    cwd: REPO_ROOT,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  let buffer = Buffer.alloc(0);
  let nextId = 1;
  const pending = new Map();

  proc.stderr.on('data', (chunk) => {
    outputChannel?.appendLine?.(`[islx-lsp] ${chunk.toString('utf8').trimEnd()}`);
  });

  proc.stdout.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8')]);
    const { messages, remaining } = drainLspMessages(buffer);
    buffer = remaining;
    for (const raw of messages) {
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        continue;
      }
      if (msg.id !== undefined && pending.has(msg.id)) {
        const { resolve: res } = pending.get(msg.id);
        pending.delete(msg.id);
        res(msg);
      } else if (msg.method === 'textDocument/publishDiagnostics' && typeof onDiagnostics === 'function') {
        onDiagnostics(msg.params);
      }
    }
  });

  function sendRequest(method, params = {}) {
    const id = nextId++;
    proc.stdin.write(encodeLspMessage({ jsonrpc: '2.0', id, method, params }));
    return new Promise((res, rej) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        rej(new Error(`LSP request timed out: ${method}`));
      }, 15000);
      pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          res(msg);
        },
      });
    });
  }

  function sendNotification(method, params = {}) {
    proc.stdin.write(encodeLspMessage({ jsonrpc: '2.0', method, params }));
  }

  async function stop() {
    try {
      await sendRequest('shutdown', {});
      sendNotification('exit', {});
    } catch {
      proc.kill();
    }
  }

  return { proc, sendRequest, sendNotification, stop };
}

function toVscodeRange(vscode, r) {
  return new vscode.Range(
    new vscode.Position(r.start.line, r.start.character),
    new vscode.Position(r.end.line, r.end.character),
  );
}

function toVscodeSeverity(vscode, sev) {
  switch (sev) {
    case 1:
      return vscode.DiagnosticSeverity.Error;
    case 2:
      return vscode.DiagnosticSeverity.Warning;
    case 3:
      return vscode.DiagnosticSeverity.Information;
    default:
      return vscode.DiagnosticSeverity.Hint;
  }
}

let activeClient = null;

/**
 * Dependency-injected extension binder (usable with real `vscode` API or mock test harness).
 */
export async function createIslxExtension(vscode, context) {
  const config = vscode.workspace.getConfiguration('islx');
  const nodePath = config.get('nodePath', 'node') || 'node';
  const lspEnabled = config.get('lsp.enable', true);
  const outputChannel = vscode.window.createOutputChannel('ISLX Language Server');
  const diagnosticCollection = vscode.languages.createDiagnosticCollection('islx');
  context.subscriptions.push(outputChannel, diagnosticCollection);

  if (lspEnabled) {
    activeClient = createStdioLspClient({
      nodePath,
      outputChannel,
      onDiagnostics: (params) => {
        if (!params?.uri) return;
        const uri = vscode.Uri.parse(params.uri);
        const diags = (params.diagnostics || []).map((d) => {
          const diag = new vscode.Diagnostic(
            toVscodeRange(vscode, d.range),
            d.message,
            toVscodeSeverity(vscode, d.severity),
          );
          if (d.code !== undefined) diag.code = d.code;
          if (d.source) diag.source = d.source;
          return diag;
        });
        diagnosticCollection.set(uri, diags);
      },
    });

    await activeClient.sendRequest('initialize', {
      processId: process.pid,
      rootUri: vscode.workspace.workspaceFolders?.[0]?.uri?.toString() ?? null,
      capabilities: {},
    });
    activeClient.sendNotification('initialized', {});

    const openDoc = (doc) => {
      if (doc?.languageId !== 'islx') return;
      activeClient?.sendNotification('textDocument/didOpen', {
        textDocument: {
          uri: doc.uri.toString(),
          languageId: 'islx',
          version: doc.version,
          text: doc.getText(),
        },
      });
    };

    for (const doc of vscode.workspace.textDocuments || []) {
      openDoc(doc);
    }

    context.subscriptions.push(
      vscode.workspace.onDidOpenTextDocument(openDoc),
      vscode.workspace.onDidChangeTextDocument((event) => {
        if (event?.document?.languageId !== 'islx') return;
        activeClient?.sendNotification('textDocument/didChange', {
          textDocument: {
            uri: event.document.uri.toString(),
            version: event.document.version,
          },
          contentChanges: [{ text: event.document.getText() }],
        });
      }),
      vscode.workspace.onDidSaveTextDocument((doc) => {
        if (doc?.languageId !== 'islx') return;
        activeClient?.sendNotification('textDocument/didSave', {
          textDocument: { uri: doc.uri.toString() },
          text: doc.getText(),
        });
      }),
      vscode.workspace.onDidCloseTextDocument((doc) => {
        if (doc?.languageId !== 'islx') return;
        diagnosticCollection.delete(doc.uri);
        activeClient?.sendNotification('textDocument/didClose', {
          textDocument: { uri: doc.uri.toString() },
        });
      }),
      vscode.languages.registerHoverProvider('islx', {
        async provideHover(document, position) {
          if (!activeClient) return null;
          const res = await activeClient.sendRequest('textDocument/hover', {
            textDocument: { uri: document.uri.toString() },
            position: { line: position.line, character: position.character },
          });
          const hover = res?.result;
          if (!hover?.contents?.value) return null;
          const md = new vscode.MarkdownString(hover.contents.value);
          md.isTrusted = true;
          return new vscode.Hover(md, hover.range ? toVscodeRange(vscode, hover.range) : undefined);
        },
      }),
      vscode.languages.registerCodeActionsProvider('islx', {
        async provideCodeActions(document, range, actionCtx) {
          if (!activeClient) return [];
          const res = await activeClient.sendRequest('textDocument/codeAction', {
            textDocument: { uri: document.uri.toString() },
            range: {
              start: { line: range.start.line, character: range.start.character },
              end: { line: range.end.line, character: range.end.character },
            },
            context: {
              diagnostics: (actionCtx?.diagnostics || []).map((d) => ({
                code: d.code,
                message: d.message,
              })),
            },
          });
          return (res?.result || []).map((ca) => {
            const action = new vscode.CodeAction(ca.title, vscode.CodeActionKind.QuickFix);
            action.isPreferred = Boolean(ca.isPreferred);
            const edit = new vscode.WorkspaceEdit();
            for (const [editUri, textEdits] of Object.entries(ca.edit?.changes || {})) {
              const targetUri = vscode.Uri.parse(editUri);
              for (const te of textEdits) {
                edit.replace(targetUri, toVscodeRange(vscode, te.range), te.newText);
              }
            }
            action.edit = edit;
            return action;
          });
        },
      }),
    );
  }

  context.subscriptions.push(
    vscode.commands.registerCommand('islx.challengeCurrentFile', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showWarningMessage('Open an .islx file to run ISLX Challenger.');
        return;
      }
      const filePath = editor.document.uri.fsPath;
      const { parsed, stderr } = await runIslxCliJson(nodePath, ['challenge', filePath], REPO_ROOT);
      outputChannel.clear();
      outputChannel.appendLine(JSON.stringify(parsed || { error: stderr }, null, 2));
      outputChannel.show(true);
      if (parsed?.passed) {
        vscode.window.showInformationMessage(
          `ISLX Challenger PASS: 0 loopholes, ${(parsed.mutationKillRate * 100).toFixed(1)}% kill rate.`,
        );
      } else {
        vscode.window.showErrorMessage(
          `ISLX Challenger FAIL: ${parsed?.loopholesFound?.length ?? 0} loophole(s) found. See ISLX Output.`,
        );
      }
    }),
    vscode.commands.registerCommand('islx.proveCurrentFileSmt', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showWarningMessage('Open an .islx file to run ISLX Dual-SMT Prover.');
        return;
      }
      const filePath = editor.document.uri.fsPath;
      const { parsed, stderr } = await runIslxCliJson(nodePath, ['prove', filePath], REPO_ROOT);
      outputChannel.clear();
      outputChannel.appendLine(JSON.stringify(parsed || { error: stderr }, null, 2));
      outputChannel.show(true);
      if (parsed?.ok) {
        vscode.window.showInformationMessage(
          `ISLX Dual-SMT ${parsed.tier}: ${parsed.provenCount}/${parsed.totalObligations} obligations proven.`,
        );
      } else {
        vscode.window.showErrorMessage(
          `ISLX Dual-SMT ${parsed?.tier || 'ERROR'}: falsified=${parsed?.falsifiedCount ?? '?'}. See ISLX Output.`,
        );
      }
    }),
    vscode.commands.registerCommand('islx.copyMcpConfig', async () => {
      const defaultClient = config.get('mcp.defaultClient', 'claude-code') || 'claude-code';
      const picked = await vscode.window.showQuickPick(
        ['claude-code', 'cursor', 'claude-desktop', 'antigravity'],
        { placeHolder: `Select MCP client config to copy (default: ${defaultClient})` },
      );
      const client = picked || defaultClient;
      const wsRoot = vscode.workspace.workspaceFolders?.[0]?.uri?.fsPath || REPO_ROOT;
      const payload = generateMcpClientConfig(client, { repoRoot: wsRoot });
      const jsonText = `${JSON.stringify(payload.config, null, 2)}\n`;
      await vscode.env.clipboard.writeText(jsonText);
      outputChannel.clear();
      outputChannel.appendLine(`# MCP Config for ${client} (${payload.suggestedTargetPath})`);
      outputChannel.appendLine(jsonText);
      outputChannel.show(true);
      vscode.window.showInformationMessage(`Copied ISLX MCP config for ${client} to clipboard.`);
    }),
  );
}

export async function activate(context) {
  const vscode = await import('vscode');
  return createIslxExtension(vscode, context);
}

export async function deactivate() {
  if (activeClient) {
    const client = activeClient;
    activeClient = null;
    await client.stop();
  }
}
