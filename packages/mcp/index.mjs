// Public entrypoint for ISLX Model Context Protocol (MCP) Server.
// Zero external npm dependencies; Node >= 20.20.2 ESM.

export {
  CAPABILITY_MANIFEST_SCHEMA,
  DEFAULT_PROTOCOL_VERSION,
  MCP_RESOURCES,
  MCP_WIRE_CONTRACT_VERSION,
  SERVER_CAPABILITIES,
  SERVER_INFO,
  SUPPORTED_PROTOCOL_VERSIONS,
  SUPPORTED_RECEIPT_SCHEMAS,
  VERIFICATION_RECEIPT_SCHEMA,
  createIslxMcpServer,
  createMcpVerificationReceipt,
  drainFramedMessages,
  handleMcpRequest,
  readMcpResource,
  startStdioMcpServer,
  verifyMcpVerificationReceipt,
} from './server.mjs';

export {
  MCP_TOOL_DEFINITIONS,
  callMcpTool,
  hasMcpTool,
} from './tools.mjs';

export {
  DEFAULT_REPO_ROOT,
  SUPPORTED_MCP_CLIENTS,
  generateMcpClientConfig,
  writeMcpClientConfig,
} from './installer.mjs';
