#!/usr/bin/env node
import { startStdioMcpServer } from '../dist/packages/mcp/index.mjs';

startStdioMcpServer();
await new Promise((resolveDone) => {
  process.stdin.once('end', resolveDone);
  process.stdin.once('close', resolveDone);
});
