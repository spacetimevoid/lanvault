import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { MSG, generatePairingCode } from './crypto.mjs';
import { performClientHandshake, performServerHandshake } from './framing.mjs';
import {
  DEFAULT_DISCOVERY_PORT,
  DEFAULT_TRANSFER_PORT,
  getLocalLanAddresses,
  startBeacon,
} from './discovery.mjs';

export const CHUNK_SIZE = 64 * 1024; // 64 KiB per encrypted AES-256-GCM record
const WINDOWS_RESERVED_NAMES = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;

/**
 * Strictly sanitizes a relative file path received over the network to prevent
 * path traversal, drive-letter injection, null bytes, and Windows reserved filenames.
 */
export function sanitizeRelativePath(rawPath) {
  if (typeof rawPath !== 'string' || rawPath.length === 0 || rawPath.length > 1024) {
    throw new Error('Tên file không hợp lệ.');
  }
  if (rawPath.includes('\0')) {
    throw new Error('Tên file chứa ký tự NULL không hợp lệ.');
  }

  const normalized = rawPath.replace(/\\/g, '/').replace(/^\/+/, '');
  const rawSegments = normalized.split('/').filter((s) => s.length > 0);
  if (rawSegments.length === 0) {
    throw new Error('Tên file rỗng.');
  }

  const safeSegments = rawSegments.map((seg) => {
    if (seg === '.' || seg === '..') {
      throw new Error(`Phát hiện đường dẫn nguy hiểm (path traversal): "${rawPath}"`);
    }
    if (/^[a-zA-Z]:/.test(seg)) {
      throw new Error(`Đường dẫn chứa tên ổ đĩa không hợp lệ: "${rawPath}"`);
    }
    // Strip control characters and characters invalid on Windows filesystems
    let cleaned = seg.replace(/[\x00-\x1f<>:"|?*]/g, '_').replace(/[. ]+$/, '');
    if (!cleaned || cleaned === '.' || cleaned === '..') {
      cleaned = '_file';
    }
    const baseWithoutExt = cleaned.split('.')[0];
    if (WINDOWS_RESERVED_NAMES.test(baseWithoutExt)) {
      cleaned = `_${cleaned}`;
    }
    return cleaned;
  });

  return path.join(...safeSegments);
}

/**
 * Resolves a safe target path strictly inside destDir without overwriting existing files.
 */
export async function resolveSafeOutputPath(destDir, rawRelPath) {
  const resolvedDest = path.resolve(destDir);
  const safeRel = sanitizeRelativePath(rawRelPath);
  const candidate = path.resolve(resolvedDest, safeRel);

  const prefix = resolvedDest.endsWith(path.sep)
    ? resolvedDest
    : resolvedDest + path.sep;
  if (!candidate.startsWith(prefix)) {
    throw new Error(`Đường dẫn đích vượt ra ngoài thư mục lưu trữ: "${rawRelPath}"`);
  }

  await fsp.mkdir(path.dirname(candidate), { recursive: true });

  const parsed = path.parse(candidate);
  let finalPath = candidate;
  let counter = 1;
  while (true) {
    try {
      await fsp.access(finalPath);
      finalPath = path.join(parsed.dir, `${parsed.name} (${counter})${parsed.ext}`);
      counter += 1;
    } catch {
      return finalPath;
    }
  }
}

/**
 * Recursively collects files from a list of local file/folder paths.
 */
export async function collectLocalInputs(inputPaths) {
  const files = [];
  let totalBytes = 0;

  async function walk(absPath, relPrefix) {
    const stat = await fsp.stat(absPath);
    if (stat.isFile()) {
      const relPath = relPrefix || path.basename(absPath);
      files.push({
        type: 'file',
        absPath,
        relPath: relPath.replace(/\\/g, '/'),
        size: stat.size,
      });
      totalBytes += stat.size;
    } else if (stat.isDirectory()) {
      const folderName = relPrefix || path.basename(absPath);
      const entries = await fsp.readdir(absPath, { withFileTypes: true });
      for (const entry of entries) {
        const childAbs = path.join(absPath, entry.name);
        const childRel = `${folderName}/${entry.name}`;
        await walk(childAbs, childRel);
      }
    }
  }

  for (const p of inputPaths) {
    const resolved = path.resolve(p);
    await walk(resolved, '');
  }

  return { files, totalBytes };
}

function parseJsonPayload(buf) {
  try {
    return JSON.parse(buf.toString('utf8'));
  } catch {
    throw new Error('Gói điều khiển JSON không hợp lệ.');
  }
}

async function writeFileChunk(writeStream, chunk) {
  if (writeStream.write(chunk)) return;
  await new Promise((resolve, reject) => {
    const onDrain = () => {
      cleanup();
      resolve();
    };
    const onErr = (err) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      writeStream.off('drain', onDrain);
      writeStream.off('error', onErr);
    };
    writeStream.once('drain', onDrain);
    writeStream.once('error', onErr);
  });
}

async function closeWriteStream(writeStream) {
  await new Promise((resolve, reject) => {
    writeStream.once('finish', resolve);
    writeStream.once('error', reject);
    writeStream.end();
  });
}

/**
 * Starts an E2EE LAN file receiver server.
 */
export async function startReceiver({
  destDir,
  pairingCode = generatePairingCode(),
  port = DEFAULT_TRANSFER_PORT,
  host = '0.0.0.0',
  discoverable = true,
  discoveryPort = DEFAULT_DISCOVERY_PORT,
  deviceName = os.hostname(),
  maxFailedAuth = 5,
  onEvent = () => {},
} = {}) {
  const resolvedDest = path.resolve(destDir || path.join(process.cwd(), 'received'));
  await fsp.mkdir(resolvedDest, { recursive: true });

  const sessionId = crypto.randomBytes(8).toString('hex');
  let failedAuthCount = 0;
  let locked = false;
  let busy = false;
  let pendingConnections = 0;
  let activeConn = null;
  let beacon = null;
  let sessionChain = Promise.resolve();
  const receivedFiles = [];

  const emit = (type, detail = {}) => {
    try {
      onEvent({ type, timestamp: Date.now(), ...detail });
    } catch {
      // Never break transfer because of UI callback error
    }
  };

  const server = net.createServer((socket) => {
    socket.setNoDelay(true);
    const remoteIp = socket.remoteAddress || 'unknown';

    if (locked) {
      emit('security_blocked', {
        remoteIp,
        reason: 'Phiên nhận đã bị khóa do nhập sai mã ghép nối quá nhiều lần.',
      });
      socket.destroy();
      return;
    }

    if (pendingConnections >= 4) {
      emit('busy_rejected', {
        remoteIp,
        reason: 'Quá nhiều kết nối đồng thời đang chờ.',
      });
      socket.destroy();
      return;
    }

    pendingConnections += 1;
    // Pause socket while waiting its turn in the serialized queue so ClientHello bytes aren't lost
    socket.pause();

    sessionChain = sessionChain.then(async () => {
      pendingConnections -= 1;
      if (socket.destroyed || locked) {
        if (!socket.destroyed) socket.destroy();
        return;
      }

      busy = true;
      socket.resume();
      emit('incoming_connection', { remoteIp });

      let conn = null;
      let tempPath = null;
      let writeStream = null;

      try {
        try {
          conn = await performServerHandshake(socket, pairingCode);
        } catch (authErr) {
          failedAuthCount += 1;
          emit('auth_failed', {
            remoteIp,
            failedAuthCount,
            maxFailedAuth,
            message: authErr.message,
          });
          if (failedAuthCount >= maxFailedAuth) {
            locked = true;
            if (beacon) beacon.stop();
            emit('session_locked', {
              reason: `Đã khóa phiên sau ${failedAuthCount} lần xác thực thất bại. Vui lòng tạo mã ghép nối mới.`,
            });
          }
          return;
        }

        activeConn = conn;
        failedAuthCount = 0;
        emit('authenticated', { remoteIp, sas: conn.sas });

        // 1. Read encrypted SESSION_MANIFEST
        const manifestRec = await conn.recvRecord(30000);
        if (manifestRec.msgType !== MSG.SESSION_MANIFEST) {
          throw new Error('Thiếu thông tin phiên truyền (SESSION_MANIFEST).');
        }
        const manifest = parseJsonPayload(manifestRec.payload);
        const expectedFileCount = Number(manifest.fileCount);
        const totalExpectedBytes = Number(manifest.totalBytes);
        if (
          !Number.isInteger(expectedFileCount) ||
          expectedFileCount < 1 ||
          expectedFileCount > 100000 ||
          !Number.isFinite(totalExpectedBytes) ||
          totalExpectedBytes < 0
        ) {
          throw new Error('Thông tin phiên truyền không hợp lệ.');
        }

        emit('transfer_start', {
          remoteIp,
          sas: conn.sas,
          fileCount: expectedFileCount,
          totalBytes: totalExpectedBytes,
        });

        let totalBytesReceived = 0;
        const startTime = Date.now();
        let lastProgressEmit = 0;

        for (let fileIdx = 0; fileIdx < expectedFileCount; fileIdx++) {
          const hdrRec = await conn.recvRecord(30000);
          if (hdrRec.msgType !== MSG.FILE_HEADER) {
            throw new Error('Gói tin tiêu đề file không đúng thứ tự.');
          }
          const hdr = parseJsonPayload(hdrRec.payload);
          const expectedSize = Number(hdr.size);
          if (!Number.isFinite(expectedSize) || expectedSize < 0) {
            throw new Error('Kích thước file không hợp lệ.');
          }

          const finalPath = await resolveSafeOutputPath(resolvedDest, hdr.relPath);
          const safeDisplayName = path.relative(resolvedDest, finalPath);

          // Write to temporary file inside destination directory for atomic rename
          tempPath = path.join(
            path.dirname(finalPath),
            `.lanvault-${crypto.randomBytes(6).toString('hex')}.part`
          );
          writeStream = fs.createWriteStream(tempPath);
          const hash = crypto.createHash('sha256');
          let fileBytesReceived = 0;

          emit('file_start', {
            index: fileIdx + 1,
            fileCount: expectedFileCount,
            relPath: safeDisplayName,
            size: expectedSize,
          });

          while (true) {
            const rec = await conn.recvRecord(60000);
            if (rec.msgType === MSG.FILE_CHUNK) {
              fileBytesReceived += rec.payload.length;
              totalBytesReceived += rec.payload.length;
              if (fileBytesReceived > expectedSize) {
                throw new Error('Dữ liệu nhận vượt quá kích thước file khai báo.');
              }
              hash.update(rec.payload);
              await writeFileChunk(writeStream, rec.payload);

              const now = Date.now();
              if (now - lastProgressEmit >= 120 || fileBytesReceived === expectedSize) {
                lastProgressEmit = now;
                const elapsedSec = Math.max((now - startTime) / 1000, 0.001);
                emit('progress', {
                  index: fileIdx + 1,
                  fileCount: expectedFileCount,
                  relPath: safeDisplayName,
                  fileBytes: fileBytesReceived,
                  fileSize: expectedSize,
                  totalBytes: totalBytesReceived,
                  totalExpectedBytes,
                  speedBps: Math.round(totalBytesReceived / elapsedSec),
                });
              }
            } else if (rec.msgType === MSG.FILE_END) {
              const endInfo = parseJsonPayload(rec.payload);
              await closeWriteStream(writeStream);
              writeStream = null;

              if (fileBytesReceived !== expectedSize) {
                throw new Error(
                  `Kích thước file không khớp: nhận ${fileBytesReceived}/${expectedSize} bytes.`
                );
              }

              const actualSha256 = hash.digest('hex');
              if (
                typeof endInfo.sha256 !== 'string' ||
                actualSha256.toLowerCase() !== endInfo.sha256.toLowerCase()
              ) {
                throw new Error('Mã kiểm tra SHA-256 không khớp! File đã bị lỗi hoặc can thiệp.');
              }

              await fsp.rename(tempPath, finalPath);
              tempPath = null;

              const fileRecord = {
                relPath: safeDisplayName,
                savedPath: finalPath,
                size: fileBytesReceived,
                sha256: actualSha256,
                receivedAt: Date.now(),
              };
              receivedFiles.push(fileRecord);

              await conn.sendJson(MSG.FILE_ACK, {
                ok: true,
                sha256: actualSha256,
                savedName: safeDisplayName,
              });

              emit('file_complete', {
                index: fileIdx + 1,
                fileCount: expectedFileCount,
                ...fileRecord,
              });
              break;
            } else if (rec.msgType === MSG.ERROR) {
              const errObj = parseJsonPayload(rec.payload);
              throw new Error(`Máy gửi báo lỗi: ${errObj.message || 'Không rõ nguyên nhân'}`);
            } else {
              throw new Error(`Loại gói tin không mong đợi: 0x${rec.msgType.toString(16)}`);
            }
          }
        }

        const doneRec = await conn.recvRecord(30000);
        if (doneRec.msgType !== MSG.SESSION_DONE) {
          throw new Error('Thiếu gói kết thúc phiên (SESSION_DONE).');
        }
        await conn.sendJson(MSG.SESSION_DONE, { ok: true });

        const elapsedSec = Math.max((Date.now() - startTime) / 1000, 0.001);
        emit('transfer_complete', {
          remoteIp,
          sas: conn.sas,
          fileCount: expectedFileCount,
          totalBytes: totalBytesReceived,
          durationSec: Number(elapsedSec.toFixed(2)),
          avgSpeedBps: Math.round(totalBytesReceived / elapsedSec),
        });
      } catch (err) {
        if (writeStream) {
          try {
            writeStream.destroy();
          } catch {
            // ignore
          }
        }
        if (tempPath) {
          try {
            await fsp.unlink(tempPath);
          } catch {
            // ignore
          }
        }
        emit('transfer_error', {
          remoteIp,
          message: err.message || String(err),
        });
      } finally {
        if (conn) conn.close();
        activeConn = null;
        busy = false;
      }
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

  const actualPort = server.address().port;
  const addresses = getLocalLanAddresses();

  if (discoverable) {
    beacon = startBeacon({
      sessionId,
      name: deviceName,
      tcpPort: actualPort,
      discoveryPort,
    });
  }

  emit('listening', {
    port: actualPort,
    addresses,
    destDir: resolvedDest,
    pairingCode,
    discoverable,
  });

  return {
    sessionId,
    port: actualPort,
    addresses,
    destDir: resolvedDest,
    pairingCode,
    discoverable,
    getStatus() {
      return {
        sessionId,
        port: actualPort,
        addresses: getLocalLanAddresses(),
        destDir: resolvedDest,
        pairingCode,
        discoverable,
        locked,
        busy,
        failedAuthCount,
        maxFailedAuth,
        receivedFiles: [...receivedFiles],
      };
    },
    async stop() {
      if (beacon) {
        beacon.stop();
        beacon = null;
      }
      if (activeConn) {
        activeConn.destroy();
        activeConn = null;
      }
      await new Promise((resolve) => server.close(() => resolve()));
      emit('stopped', {});
    },
  };
}

/**
 * Connects to a LanVault receiver, performs mutual X25519 + scrypt PSK authentication,
 * and streams encrypted files with per-file SHA-256 verification.
 *
 * Each item in `items` can be:
 * - { type: 'file', absPath, relPath, size }
 * - { type: 'stream', relPath, size, createStream: () => Readable }
 */
export async function sendItems({
  host,
  port = DEFAULT_TRANSFER_PORT,
  pairingCode,
  items,
  connectTimeoutMs = 10000,
  onEvent = () => {},
}) {
  if (!host) throw new Error('Thiếu địa chỉ IP máy nhận.');
  if (!pairingCode) throw new Error('Thiếu mã ghép nối.');
  if (!Array.isArray(items) || items.length === 0) {
    throw new Error('Không có file nào để gửi.');
  }

  const emit = (type, detail = {}) => {
    try {
      onEvent({ type, timestamp: Date.now(), ...detail });
    } catch {
      // ignore
    }
  };

  const totalBytes = items.reduce((sum, item) => sum + Number(item.size || 0), 0);

  emit('connecting', { host, port });

  const socket = await new Promise((resolve, reject) => {
    const s = net.createConnection({ host, port });
    s.setNoDelay(true);
    const timer = setTimeout(() => {
      s.destroy();
      reject(new Error(`Không thể kết nối tới ${host}:${port} (hết thời gian chờ).`));
    }, connectTimeoutMs);

    s.once('connect', () => {
      clearTimeout(timer);
      resolve(s);
    });
    s.once('error', (err) => {
      clearTimeout(timer);
      reject(new Error(`Lỗi kết nối tới ${host}:${port}: ${err.message}`));
    });
  });

  let conn = null;
  try {
    conn = await performClientHandshake(socket, pairingCode);
    emit('authenticated', { host, port, sas: conn.sas });

    await conn.sendJson(MSG.SESSION_MANIFEST, {
      fileCount: items.length,
      totalBytes,
    });

    emit('transfer_start', {
      host,
      port,
      sas: conn.sas,
      fileCount: items.length,
      totalBytes,
    });

    let totalBytesSent = 0;
    const startTime = Date.now();
    let lastProgressEmit = 0;
    const sentResults = [];

    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      const relPath = item.relPath || path.basename(item.absPath || 'file.bin');
      const expectedSize = Number(item.size);

      await conn.sendJson(MSG.FILE_HEADER, {
        relPath,
        size: expectedSize,
      });

      emit('file_start', {
        index: i + 1,
        fileCount: items.length,
        relPath,
        size: expectedSize,
      });

      const hash = crypto.createHash('sha256');
      let fileBytesSent = 0;

      const stream =
        item.type === 'stream'
          ? item.createStream()
          : fs.createReadStream(item.absPath, { highWaterMark: CHUNK_SIZE });

      for await (const rawChunk of stream) {
        const chunkBuf = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
        // Split into <= CHUNK_SIZE records in case an external stream yields larger buffers
        for (let offset = 0; offset < chunkBuf.length; offset += CHUNK_SIZE) {
          const slice = chunkBuf.subarray(offset, Math.min(offset + CHUNK_SIZE, chunkBuf.length));
          hash.update(slice);
          await conn.sendRecord(MSG.FILE_CHUNK, slice);
          fileBytesSent += slice.length;
          totalBytesSent += slice.length;

          const now = Date.now();
          if (now - lastProgressEmit >= 120 || fileBytesSent === expectedSize) {
            lastProgressEmit = now;
            const elapsedSec = Math.max((now - startTime) / 1000, 0.001);
            emit('progress', {
              index: i + 1,
              fileCount: items.length,
              relPath,
              fileBytes: fileBytesSent,
              fileSize: expectedSize,
              totalBytes: totalBytesSent,
              totalExpectedBytes: totalBytes,
              speedBps: Math.round(totalBytesSent / elapsedSec),
            });
          }
        }
      }

      if (fileBytesSent !== expectedSize) {
        throw new Error(
          `Kích thước file "${relPath}" đã thay đổi trong lúc gửi (${fileBytesSent}/${expectedSize}).`
        );
      }

      const sha256 = hash.digest('hex');
      await conn.sendJson(MSG.FILE_END, { sha256, size: fileBytesSent });

      const ackRec = await conn.recvRecord(60000);
      if (ackRec.msgType !== MSG.FILE_ACK) {
        throw new Error(`Máy nhận không xác nhận file "${relPath}".`);
      }
      const ack = parseJsonPayload(ackRec.payload);
      if (!ack.ok || ack.sha256 !== sha256) {
        throw new Error(`Xác nhận SHA-256 từ máy nhận không khớp cho "${relPath}".`);
      }

      const result = { relPath, size: fileBytesSent, sha256 };
      sentResults.push(result);
      emit('file_complete', {
        index: i + 1,
        fileCount: items.length,
        ...result,
      });
    }

    await conn.sendJson(MSG.SESSION_DONE, { ok: true });
    const doneAck = await conn.recvRecord(30000);
    if (doneAck.msgType !== MSG.SESSION_DONE) {
      throw new Error('Không nhận được xác nhận kết thúc phiên từ máy nhận.');
    }

    const elapsedSec = Math.max((Date.now() - startTime) / 1000, 0.001);
    const summary = {
      sas: conn.sas,
      fileCount: items.length,
      totalBytes: totalBytesSent,
      durationSec: Number(elapsedSec.toFixed(2)),
      avgSpeedBps: Math.round(totalBytesSent / elapsedSec),
      files: sentResults,
    };
    emit('transfer_complete', summary);
    return summary;
  } finally {
    if (conn) conn.close();
    else if (!socket.destroyed) socket.destroy();
  }
}

/**
 * Convenience helper to send local file/folder paths.
 */
export async function sendLocalPaths({
  host,
  port = DEFAULT_TRANSFER_PORT,
  pairingCode,
  paths,
  onEvent = () => {},
}) {
  const { files } = await collectLocalInputs(paths);
  if (files.length === 0) {
    throw new Error('Không tìm thấy file nào trong đường dẫn đã chọn.');
  }
  return sendItems({ host, port, pairingCode, items: files, onEvent });
}
