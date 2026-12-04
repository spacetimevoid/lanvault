import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generatePairingCode, generateSessionToken, verifyMacConstantTime } from './crypto.mjs';
import {
  DEFAULT_TRANSFER_PORT,
  getLocalLanAddresses,
  startDiscoveryListener,
} from './discovery.mjs';
import { sendItems, sendLocalPaths, startReceiver } from './transfer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_HTML_PATH = path.resolve(__dirname, '../public/index.html');

function openUrlInBrowser(url) {
  try {
    if (process.platform === 'win32') {
      spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' }).unref();
    } else if (process.platform === 'darwin') {
      spawn('open', [url], { detached: true, stdio: 'ignore' }).unref();
    } else {
      spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
    }
  } catch {
    // Non-fatal if running in headless environment
  }
}

function openDirectoryInExplorer(dirPath) {
  const resolved = path.resolve(dirPath);
  if (process.platform === 'win32') {
    execFile('explorer.exe', [resolved], () => {});
  } else if (process.platform === 'darwin') {
    execFile('open', [resolved], () => {});
  } else {
    execFile('xdg-open', [resolved], () => {});
  }
}

async function readJsonBody(req, maxBytes = 256 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw new Error('Nội dung yêu cầu quá lớn.');
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw ? JSON.parse(raw) : {};
}

function sendJson(res, statusCode, data) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

export async function startUiServer({ uiPort = 0, openBrowser = true } = {}) {
  const sessionToken = generateSessionToken();
  const tokenBuf = Buffer.from(sessionToken, 'utf8');
  const htmlTemplate = await fs.readFile(PUBLIC_HTML_PATH, 'utf8');

  const defaultDestDir = path.join(os.homedir(), 'Downloads', 'LanVault');
  let activeReceiver = null;
  let lastReceiverConfig = {
    destDir: defaultDestDir,
    port: DEFAULT_TRANSFER_PORT,
    discoverable: true,
    deviceName: os.hostname(),
  };

  const sseClients = new Set();

  function broadcastEvent(channel, payload) {
    const msg = `event: ${channel}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const res of sseClients) {
      try {
        res.write(msg);
      } catch {
        sseClients.delete(res);
      }
    }
  }

  const discovery = startDiscoveryListener({
    onPeersChanged(peers) {
      broadcastEvent('peers', { peers });
    },
  });

  function isTokenValid(provided) {
    if (typeof provided !== 'string' || provided.length !== sessionToken.length) {
      return false;
    }
    return verifyMacConstantTime(Buffer.from(provided, 'utf8'), tokenBuf);
  }

  function extractToken(req, urlObj) {
    return req.headers['x-lanvault-token'] || urlObj.searchParams.get('token') || '';
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = urlObj.pathname;

    // Pause stream immediately on raw streaming upload so no bytes are lost during handshake
    if (pathname === '/api/send/stream-file' && req.method === 'POST') {
      req.pause();
    }

    // Strict authentication for every endpoint (protects localhost against CSRF/DNS rebinding)
    const token = extractToken(req, urlObj);
    if (!isTokenValid(token)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Truy cập bị từ chối: thiếu hoặc sai phiên xác thực cục bộ (LanVault Token).');
      return;
    }

    try {
      // 1. Serve self-contained offline HTML UI
      if (pathname === '/' && req.method === 'GET') {
        const rendered = htmlTemplate.replace('__LANVAULT_TOKEN__', sessionToken);
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Content-Security-Policy':
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:;",
        });
        res.end(rendered);
        return;
      }

      // 2. Server-Sent Events stream
      if (pathname === '/api/events' && req.method === 'GET') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-store',
          Connection: 'keep-alive',
        });
        res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);
        res.write(`event: peers\ndata: ${JSON.stringify({ peers: discovery.getPeers() })}\n\n`);
        if (activeReceiver) {
          res.write(
            `event: receiver_status\ndata: ${JSON.stringify(activeReceiver.getStatus())}\n\n`
          );
        }
        sseClients.add(res);
        req.on('close', () => sseClients.delete(res));
        return;
      }

      // 3. System & status snapshot
      if (pathname === '/api/status' && req.method === 'GET') {
        sendJson(res, 200, {
          hostname: os.hostname(),
          defaultDestDir,
          defaultPort: DEFAULT_TRANSFER_PORT,
          addresses: getLocalLanAddresses(),
          peers: discovery.getPeers(),
          receiver: activeReceiver ? activeReceiver.getStatus() : null,
        });
        return;
      }

      // 4. Start receiver
      if (pathname === '/api/receiver/start' && req.method === 'POST') {
        const body = await readJsonBody(req);
        if (activeReceiver) {
          await activeReceiver.stop();
          activeReceiver = null;
        }
        const destDir = String(body.destDir || defaultDestDir).trim();
        const port = Number(body.port || DEFAULT_TRANSFER_PORT);
        const discoverable = body.discoverable !== false;
        const deviceName = String(body.deviceName || os.hostname()).trim() || os.hostname();
        const pairingCode =
          typeof body.pairingCode === 'string' && body.pairingCode.trim().length >= 8
            ? body.pairingCode.trim()
            : generatePairingCode();

        lastReceiverConfig = { destDir, port, discoverable, deviceName };

        activeReceiver = await startReceiver({
          destDir,
          port,
          pairingCode,
          discoverable,
          deviceName,
          onEvent(ev) {
            broadcastEvent('receiver', ev);
            if (activeReceiver) {
              broadcastEvent('receiver_status', activeReceiver.getStatus());
            }
          },
        });

        sendJson(res, 200, { ok: true, status: activeReceiver.getStatus() });
        return;
      }

      // 5. Stop receiver
      if (pathname === '/api/receiver/stop' && req.method === 'POST') {
        if (activeReceiver) {
          await activeReceiver.stop();
          activeReceiver = null;
        }
        broadcastEvent('receiver_status', null);
        sendJson(res, 200, { ok: true });
        return;
      }

      // 6. Regenerate one-time pairing code
      if (pathname === '/api/receiver/regenerate' && req.method === 'POST') {
        if (activeReceiver) {
          await activeReceiver.stop();
          activeReceiver = null;
        }
        const newCode = generatePairingCode();
        activeReceiver = await startReceiver({
          ...lastReceiverConfig,
          pairingCode: newCode,
          onEvent(ev) {
            broadcastEvent('receiver', ev);
            if (activeReceiver) {
              broadcastEvent('receiver_status', activeReceiver.getStatus());
            }
          },
        });
        sendJson(res, 200, { ok: true, status: activeReceiver.getStatus() });
        return;
      }

      // 7. Stream a dragged/selected file directly from browser -> 127.0.0.1 -> E2EE LAN socket
      if (pathname === '/api/send/stream-file' && req.method === 'POST') {
        const host = String(req.headers['x-target-host'] || '').trim();
        const port = Number(req.headers['x-target-port'] || DEFAULT_TRANSFER_PORT);
        const pairingCode = decodeURIComponent(String(req.headers['x-pairing-code'] || ''));
        const relPath = decodeURIComponent(String(req.headers['x-file-name'] || 'file.bin'));
        const size = Number(req.headers['content-length']);

        if (!Number.isFinite(size) || size < 0) {
          req.resume();
          sendJson(res, 400, { ok: false, error: 'Thiếu kích thước file (Content-Length).' });
          return;
        }

        const summary = await sendItems({
          host,
          port,
          pairingCode,
          items: [
            {
              type: 'stream',
              relPath,
              size,
              createStream: () => {
                req.resume();
                return req;
              },
            },
          ],
          onEvent(ev) {
            broadcastEvent('sender', ev);
          },
        });

        sendJson(res, 200, { ok: true, summary });
        return;
      }

      // 8. Send files/folders directly from local filesystem paths
      if (pathname === '/api/send/paths' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const host = String(body.host || '').trim();
        const port = Number(body.port || DEFAULT_TRANSFER_PORT);
        const pairingCode = String(body.pairingCode || '').trim();
        const paths = Array.isArray(body.paths)
          ? body.paths.map((p) => String(p).trim().replace(/^"(.*)"$/, '$1')).filter(Boolean)
          : [];

        const summary = await sendLocalPaths({
          host,
          port,
          pairingCode,
          paths,
          onEvent(ev) {
            broadcastEvent('sender', ev);
          },
        });

        sendJson(res, 200, { ok: true, summary });
        return;
      }

      // 9. Open destination folder in OS file explorer
      if (pathname === '/api/open-folder' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const dirPath = String(body.path || (activeReceiver?.destDir ?? defaultDestDir));
        await fs.mkdir(dirPath, { recursive: true });
        openDirectoryInExplorer(dirPath);
        sendJson(res, 200, { ok: true });
        return;
      }

      sendJson(res, 404, { ok: false, error: 'Không tìm thấy endpoint.' });
    } catch (err) {
      if (pathname === '/api/send/stream-file') {
        req.resume();
      }
      sendJson(res, 400, { ok: false, error: err.message || String(err) });
    }
  });

  // Bind STRICTLY to 127.0.0.1 — NEVER exposed on LAN!
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(uiPort, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  const actualPort = server.address().port;
  const uiUrl = `http://127.0.0.1:${actualPort}/?token=${sessionToken}`;

  console.log('\n╔══════════════════════════════════════════════════════════════════╗');
  console.log('║   LanVault Web UI — Chế độ Cục bộ (127.0.0.1 Only, 0% Internet) ║');
  console.log('╚══════════════════════════════════════════════════════════════════╝');
  console.log(`\n  Mở trình duyệt tại:\n  ${uiUrl}\n`);
  console.log('  • Giao diện Web chỉ chạy trên máy này (127.0.0.1), không lộ ra LAN.');
  console.log('  • Mọi file truyền qua LAN được mã hóa E2EE (X25519 + scrypt + AES-256-GCM).');
  console.log('  • Nhấn Ctrl+C để tắt ứng dụng.\n');

  if (openBrowser) {
    openUrlInBrowser(uiUrl);
  }

  const shutdown = async () => {
    discovery.stop();
    if (activeReceiver) {
      await activeReceiver.stop();
      activeReceiver = null;
    }
    for (const client of sseClients) {
      try {
        client.end();
      } catch {
        // ignore
      }
    }
    sseClients.clear();
    await new Promise((resolve) => server.close(() => resolve()));
  };

  process.once('SIGINT', async () => {
    console.log('\nĐang tắt LanVault và xóa khóa phiên...');
    await shutdown();
    process.exit(0);
  });

  return {
    port: actualPort,
    url: uiUrl,
    token: sessionToken,
    stop: shutdown,
  };
}
