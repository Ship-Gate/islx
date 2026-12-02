import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const SITE_ROOT = resolve(fileURLToPath(new URL('.', import.meta.url)));

export const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.islx': 'text/plain; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
});

const ROUTE_ALIASES = Object.freeze({
  '/': '/index.html',
  '/index': '/index.html',
  '/play': '/play.html',
  '/play/': '/play.html',
});

export function resolveSafeSitePath(requestUrl, siteRoot = SITE_ROOT) {
  const parsed = new URL(requestUrl || '/', 'http://127.0.0.1');
  let pathname = decodeURIComponent(parsed.pathname);
  if (Object.prototype.hasOwnProperty.call(ROUTE_ALIASES, pathname)) {
    pathname = ROUTE_ALIASES[pathname];
  }
  const normalizedRoot = resolve(siteRoot);
  const candidate = resolve(normalizedRoot, `.${pathname}`);
  if (candidate !== normalizedRoot && !candidate.startsWith(normalizedRoot + sep)) {
    return null;
  }
  return candidate;
}

export function getMimeType(filePath) {
  const ext = extname(filePath).toLowerCase();
  return MIME_TYPES[ext] || 'application/octet-stream';
}

export function createSiteServer({ siteRoot = SITE_ROOT } = {}) {
  const root = resolve(siteRoot);
  return createServer(async (req, res) => {
    const method = (req.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Method Not Allowed');
      return;
    }

    let filePath;
    try {
      filePath = resolveSafeSitePath(req.url, root);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Request');
      return;
    }

    if (!filePath) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }

    try {
      let info = await stat(filePath);
      if (info.isDirectory()) {
        filePath = join(filePath, 'index.html');
        info = await stat(filePath);
      }
      if (!info.isFile()) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not Found');
        return;
      }

      const contentType = getMimeType(filePath);
      const headers = {
        'Content-Type': contentType,
        'Content-Length': String(info.size),
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store',
      };

      if (method === 'HEAD') {
        res.writeHead(200, headers);
        res.end();
        return;
      }

      const body = await readFile(filePath);
      res.writeHead(200, headers);
      res.end(body);
    } catch (err) {
      const code = err?.code === 'ENOENT' || err?.code === 'ENOTDIR' ? 404 : 500;
      res.writeHead(code, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(code === 404 ? 'Not Found' : 'Internal Server Error');
    }
  });
}

export async function startSiteServer({ port = 4173, host = '127.0.0.1', siteRoot = SITE_ROOT } = {}) {
  const server = createSiteServer({ siteRoot });
  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(port, host, () => {
      server.removeListener('error', rejectListen);
      resolveListen();
    });
  });
  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const url = `http://${host}:${actualPort}`;
  return { server, port: actualPort, host, url };
}

function parseCliArgs(argv) {
  let port = Number(process.env.PORT || 4173);
  let host = process.env.HOST || '127.0.0.1';
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if ((arg === '--port' || arg === '-p') && argv[i + 1]) {
      port = Number(argv[++i]);
    } else if (arg.startsWith('--port=')) {
      port = Number(arg.slice('--port='.length));
    } else if ((arg === '--host' || arg === '-H') && argv[i + 1]) {
      host = argv[++i];
    } else if (arg.startsWith('--host=')) {
      host = arg.slice('--host='.length);
    }
  }
  return { port: Number.isFinite(port) && port >= 0 ? port : 4173, host };
}

const isMain = process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url;
if (isMain) {
  const { port, host } = parseCliArgs(process.argv.slice(2));
  startSiteServer({ port, host })
    .then(({ url }) => {
      console.log(`ISLX site server listening at ${url}`);
      console.log(`  Manifesto:  ${url}/`);
      console.log(`  Playground: ${url}/play`);
    })
    .catch((err) => {
      console.error(`Failed to start ISLX site server: ${err?.message || err}`);
      process.exit(1);
    });
}
