import { readFileSync, existsSync } from 'fs';
import { join } from 'path';
import './test-framework';

const PATCHED_VSCODE_DIR = join(process.cwd(), 'code-editor-src');
const SERVER_FILE = join(PATCHED_VSCODE_DIR, 'src/vs/server/node/remoteExtensionHostAgentServer.ts');

function readRemoteResourceHandler(): string {
  if (!existsSync(SERVER_FILE)) {
    throw new Error(`File not found: ${SERVER_FILE}`);
  }
  const content = readFileSync(SERVER_FILE, 'utf8');
  const start = content.indexOf(`if (pathname === '/vscode-remote-resource')`);
  if (start === -1) {
    throw new Error('/vscode-remote-resource handler not found');
  }
  const end = content.indexOf('return serveFile(', start);
  if (end === -1) {
    throw new Error('serveFile call not found in /vscode-remote-resource handler');
  }
  return content.substring(start, end + 'return serveFile('.length + 200);
}

describe('fix-path-traversal-vscode-remote-resource.diff validation', () => {
  test('handler should resolve symlinks of the requested file', () => {
    const handler = readRemoteResourceHandler();
    if (!handler.includes('realFilePath = await fs.promises.realpath(filePath)')) {
      throw new Error('Expected realpath resolution of the requested file not found');
    }
    console.log('PASS: Requested file path is resolved with realpath');
  });

  test('handler should resolve symlinks of the allowed roots', () => {
    const handler = readRemoteResourceHandler();
    if (!handler.includes('allowedRoots.map(root => fs.promises.realpath(root)')) {
      throw new Error('Expected realpath resolution of the allowed roots not found');
    }
    console.log('PASS: Allowed roots are resolved with realpath');
  });

  test('handler should check the resolved path against the resolved roots', () => {
    const handler = readRemoteResourceHandler();
    if (!handler.includes('isEqualOrParent(realFilePath, root, !platform.isLinux)')) {
      throw new Error('Expected allowlist check on the resolved path not found');
    }
    console.log('PASS: Resolved path is checked against resolved roots');
  });

  test('handler should serve the resolved path, not the requested path', () => {
    const handler = readRemoteResourceHandler();
    const assignIndex = handler.indexOf('filePath = realFilePath;');
    const serveIndex = handler.indexOf('return serveFile(filePath,');
    if (assignIndex === -1 || serveIndex === -1 || assignIndex > serveIndex) {
      throw new Error('Expected the resolved path to be served');
    }
    console.log('PASS: Resolved path is served');
  });
});
