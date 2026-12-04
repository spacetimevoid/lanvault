import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

import {
  AeadChannel,
  DIR_C2S,
  MSG,
  generateEphemeralKeyPair,
  generatePairingCode,
} from '../src/crypto.mjs';
import {
  resolveSafeOutputPath,
  sanitizeRelativePath,
  sendItems,
  sendLocalPaths,
  startReceiver,
} from '../src/transfer.mjs';
import { startUiServer } from '../src/ui-server.mjs';

async function makeTempDir(prefix = 'lanvault-test-') {
  return fs.mkdtemp(path.join(os.tmpdir(), prefix));
}

function sha256Buf(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * Helper: Creates a TCP proxy server that inspects and optionally transforms traffic.
 */
async function createTcpProxy(targetPort, { onClientData, onServerData } = {}) {
  const capturedC2S = [];
  const capturedS2C = [];

  const proxy = net.createServer((clientSock) => {
    const serverSock = net.createConnection({ host: '127.0.0.1', port: targetPort });
    clientSock.on('data', (chunk) => {
      capturedC2S.push(Buffer.from(chunk));
      const out = onClientData ? onClientData(Buffer.from(chunk), capturedC2S) : chunk;
      if (out && !serverSock.destroyed) serverSock.write(out);
    });
    serverSock.on('data', (chunk) => {
      capturedS2C.push(Buffer.from(chunk));
      const out = onServerData ? onServerData(Buffer.from(chunk), capturedS2C) : chunk;
      if (out && !clientSock.destroyed) clientSock.write(out);
    });
    clientSock.on('close', () => serverSock.destroy());
    serverSock.on('close', () => clientSock.destroy());
    clientSock.on('error', () => serverSock.destroy());
    serverSock.on('error', () => clientSock.destroy());
  });

  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  return {
    port: proxy.address().port,
    getCaptured: () => ({
      c2s: Buffer.concat(capturedC2S),
      s2c: Buffer.concat(capturedS2C),
    }),
    close: () => new Promise((resolve) => proxy.close(resolve)),
  };
}

test('1. Multi-file & nested folder E2EE transfer verifies SHA-256, SAS match, and safe non-overwrite', async () => {
  const srcDir = await makeTempDir('lv-src-');
  const dstDir = await makeTempDir('lv-dst-');
  const nestedDir = path.join(srcDir, 'DuAn', 'TaiLieu');
  await fs.mkdir(nestedDir, { recursive: true });

  const file1 = path.join(srcDir, 'hello.txt');
  const file2 = path.join(nestedDir, 'secret.bin');
  const data1 = Buffer.from('Xin chào mạng LAN nội bộ! Tiếng Việt UTF-8 OK.', 'utf8');
  const data2 = crypto.randomBytes(250 * 1024); // 250 KiB

  await fs.writeFile(file1, data1);
  await fs.writeFile(file2, data2);

  let receiverSas = null;
  let senderSas = null;

  const receiver = await startReceiver({
    destDir: dstDir,
    host: '127.0.0.1',
    port: 0,
    discoverable: false,
    onEvent(ev) {
      if (ev.type === 'authenticated') receiverSas = ev.sas;
    },
  });

  try {
    const summary = await sendLocalPaths({
      host: '127.0.0.1',
      port: receiver.port,
      pairingCode: receiver.pairingCode,
      paths: [file1, path.join(srcDir, 'DuAn')],
      onEvent(ev) {
        if (ev.type === 'authenticated') senderSas = ev.sas;
      },
    });

    assert.equal(summary.fileCount, 2);
    assert.ok(senderSas && senderSas === receiverSas, 'SAS must match identically on both ends');

    const recv1 = await fs.readFile(path.join(dstDir, 'hello.txt'));
    const recv2 = await fs.readFile(path.join(dstDir, 'DuAn', 'TaiLieu', 'secret.bin'));
    assert.equal(sha256Buf(recv1), sha256Buf(data1));
    assert.equal(sha256Buf(recv2), sha256Buf(data2));

    // Send hello.txt a second time -> must NOT overwrite, should create "hello (1).txt"
    await sendLocalPaths({
      host: '127.0.0.1',
      port: receiver.port,
      pairingCode: receiver.pairingCode,
      paths: [file1],
    });
    const dup = await fs.readFile(path.join(dstDir, 'hello (1).txt'));
    assert.deepEqual(dup, data1);
  } finally {
    await receiver.stop();
    await fs.rm(srcDir, { recursive: true, force: true });
    await fs.rm(dstDir, { recursive: true, force: true });
  }
});

test('2. Large multi-megabyte streaming transfer (5 MiB) across ~80 AEAD chunks', async () => {
  const srcDir = await makeTempDir('lv-big-src-');
  const dstDir = await makeTempDir('lv-big-dst-');
  const bigFile = path.join(srcDir, 'archive-5mb.bin');
  const bigBuf = crypto.randomBytes(5 * 1024 * 1024);
  await fs.writeFile(bigFile, bigBuf);

  const receiver = await startReceiver({
    destDir: dstDir,
    host: '127.0.0.1',
    port: 0,
    discoverable: false,
  });

  try {
    const summary = await sendLocalPaths({
      host: '127.0.0.1',
      port: receiver.port,
      pairingCode: receiver.pairingCode,
      paths: [bigFile],
    });
    assert.equal(summary.totalBytes, bigBuf.length);
    const received = await fs.readFile(path.join(dstDir, 'archive-5mb.bin'));
    assert.equal(sha256Buf(received), sha256Buf(bigBuf));
  } finally {
    await receiver.stop();
    await fs.rm(srcDir, { recursive: true, force: true });
    await fs.rm(dstDir, { recursive: true, force: true });
  }
});

test('3. Passive eavesdropping test: wire capture leaks ZERO plaintext filename, content, or pairing code', async () => {
  const srcDir = await makeTempDir('lv-sniff-src-');
  const dstDir = await makeTempDir('lv-sniff-dst-');
  const secretFilename = 'SUPER_SECRET_CONTRACT_2026.txt';
  const secretContent = 'MAT_KHAU_NGAN_HANG_TUYET_MAT_9876543210_DO_NOT_LEAK';
  const filePath = path.join(srcDir, secretFilename);
  await fs.writeFile(filePath, secretContent, 'utf8');

  const pairingCode = generatePairingCode();
  const receiver = await startReceiver({
    destDir: dstDir,
    host: '127.0.0.1',
    port: 0,
    pairingCode,
    discoverable: false,
  });

  const sniffer = await createTcpProxy(receiver.port);

  try {
    await sendLocalPaths({
      host: '127.0.0.1',
      port: sniffer.port,
      pairingCode,
      paths: [filePath],
    });

    const { c2s, s2c } = sniffer.getCaptured();
    const allWire = Buffer.concat([c2s, s2c]);

    assert.ok(allWire.length > 100, 'Sniffer should have captured encrypted traffic');
    assert.equal(allWire.includes(Buffer.from(secretFilename, 'utf8')), false, 'Filename MUST NOT appear in plaintext on wire');
    assert.equal(allWire.includes(Buffer.from(secretContent, 'utf8')), false, 'File content MUST NOT appear in plaintext on wire');
    assert.equal(allWire.includes(Buffer.from(pairingCode, 'utf8')), false, 'Pairing code MUST NOT appear in plaintext on wire');

    // Confirm file still arrived intact at receiver
    const saved = await fs.readFile(path.join(dstDir, secretFilename), 'utf8');
    assert.equal(saved, secretContent);
  } finally {
    await sniffer.close();
    await receiver.stop();
    await fs.rm(srcDir, { recursive: true, force: true });
    await fs.rm(dstDir, { recursive: true, force: true });
  }
});

test('4. Wrong pairing code is rejected immediately before sending any metadata', async () => {
  const srcDir = await makeTempDir('lv-wrong-src-');
  const dstDir = await makeTempDir('lv-wrong-dst-');
  const filePath = path.join(srcDir, 'private.txt');
  await fs.writeFile(filePath, 'confidential');

  const receiver = await startReceiver({
    destDir: dstDir,
    host: '127.0.0.1',
    port: 0,
    discoverable: false,
  });

  try {
    await assert.rejects(
      () =>
        sendLocalPaths({
          host: '127.0.0.1',
          port: receiver.port,
          pairingCode: 'AAAA-BBBB-CCCC',
          paths: [filePath],
        }),
      /Xác thực thất bại|Sai mã ghép nối/
    );

    const files = await fs.readdir(dstDir);
    assert.equal(files.length, 0, 'No file or temp artifact should exist after failed auth');
  } finally {
    await receiver.stop();
    await fs.rm(srcDir, { recursive: true, force: true });
    await fs.rm(dstDir, { recursive: true, force: true });
  }
});

test('5. Active MITM attack (substituting X25519 public key) is detected and aborted', async () => {
  const srcDir = await makeTempDir('lv-mitm-src-');
  const dstDir = await makeTempDir('lv-mitm-dst-');
  const filePath = path.join(srcDir, 'payload.txt');
  await fs.writeFile(filePath, 'must never reach MITM attacker');

  const receiver = await startReceiver({
    destDir: dstDir,
    host: '127.0.0.1',
    port: 0,
    discoverable: false,
  });

  // Malicious MITM replaces the client's 32-byte X25519 public key in ClientHello
  const attackerKey = generateEphemeralKeyPair();
  let modifiedHello = false;
  const mitmProxy = await createTcpProxy(receiver.port, {
    onClientData(chunk) {
      if (!modifiedHello && chunk.length >= 41) {
        modifiedHello = true;
        const tampered = Buffer.from(chunk);
        attackerKey.publicKeyRaw.copy(tampered, 9); // overwrite c_pub (bytes 9..41)
        return tampered;
      }
      return chunk;
    },
  });

  try {
    await assert.rejects(
      () =>
        sendLocalPaths({
          host: '127.0.0.1',
          port: mitmProxy.port,
          pairingCode: receiver.pairingCode,
          paths: [filePath],
        }),
      /Xác thực thất bại|MITM/
    );
    const files = await fs.readdir(dstDir);
    assert.equal(files.length, 0);
  } finally {
    await mitmProxy.close();
    await receiver.stop();
    await fs.rm(srcDir, { recursive: true, force: true });
    await fs.rm(dstDir, { recursive: true, force: true });
  }
});

test('6. In-transit ciphertext bit-flip tampering is caught by AES-256-GCM and cleans up .part file', async () => {
  const srcDir = await makeTempDir('lv-tamper-src-');
  const dstDir = await makeTempDir('lv-tamper-dst-');
  const filePath = path.join(srcDir, 'integrity.bin');
  await fs.writeFile(filePath, crypto.randomBytes(200 * 1024));

  const receiver = await startReceiver({
    destDir: dstDir,
    host: '127.0.0.1',
    port: 0,
    discoverable: false,
  });

  // Let handshake (73B ClientHello + 32B ClientAuth = 105B) pass, then flip 1 bit in encrypted payload
  let totalC2S = 0;
  let flipped = false;
  const tamperProxy = await createTcpProxy(receiver.port, {
    onClientData(chunk) {
      const prev = totalC2S;
      totalC2S += chunk.length;
      if (!flipped && totalC2S > 300) {
        flipped = true;
        const tampered = Buffer.from(chunk);
        const idx = Math.max(0, 300 - prev);
        tampered[idx] ^= 0x01; // flip 1 single bit!
        return tampered;
      }
      return chunk;
    },
  });

  try {
    await assert.rejects(() =>
      sendLocalPaths({
        host: '127.0.0.1',
        port: tamperProxy.port,
        pairingCode: receiver.pairingCode,
        paths: [filePath],
      })
    );

    // Give receiver a brief moment to clean up temp .part file
    await new Promise((r) => setTimeout(r, 150));
    const files = await fs.readdir(dstDir);
    assert.equal(files.length, 0, 'Corrupted file and .part temp file MUST be deleted');
  } finally {
    await tamperProxy.close();
    await receiver.stop();
    await fs.rm(srcDir, { recursive: true, force: true });
    await fs.rm(dstDir, { recursive: true, force: true });
  }
});

test('7. Replay & reordering attacks fail due to monotonic sequence counter in nonce + AAD', () => {
  const key = crypto.randomBytes(32);
  const prefix = crypto.randomBytes(4);
  const enc = new AeadChannel(key, prefix, DIR_C2S);
  const dec = new AeadChannel(key, prefix, DIR_C2S);

  const rec0 = enc.encryptRecord(MSG.FILE_CHUNK, Buffer.from('chunk-0'));
  const rec1 = enc.encryptRecord(MSG.FILE_CHUNK, Buffer.from('chunk-1'));

  // Reordering: trying to decrypt rec1 before rec0 MUST fail
  assert.throws(() => dec.decryptRecord(rec1.ciphertext, rec1.tag), /AES-256-GCM/);

  // Fresh decryptor decrypting in order works, but replaying rec0 at seq=1 MUST fail
  const dec2 = new AeadChannel(key, prefix, DIR_C2S);
  const p0 = dec2.decryptRecord(rec0.ciphertext, rec0.tag);
  assert.equal(p0.payload.toString(), 'chunk-0');
  assert.throws(() => dec2.decryptRecord(rec0.ciphertext, rec0.tag), /AES-256-GCM/);

  enc.destroy();
  dec.destroy();
  dec2.destroy();
});

test('8. Brute-force protection locks session after maxFailedAuth wrong attempts', async () => {
  const srcDir = await makeTempDir('lv-lock-src-');
  const dstDir = await makeTempDir('lv-lock-dst-');
  const filePath = path.join(srcDir, 'a.txt');
  await fs.writeFile(filePath, 'test');

  const receiver = await startReceiver({
    destDir: dstDir,
    host: '127.0.0.1',
    port: 0,
    discoverable: false,
    maxFailedAuth: 3,
  });

  try {
    for (let i = 0; i < 3; i++) {
      await assert.rejects(() =>
        sendLocalPaths({
          host: '127.0.0.1',
          port: receiver.port,
          pairingCode: 'XXXX-YYYY-ZZZZ',
          paths: [filePath],
        })
      );
      await new Promise((r) => setTimeout(r, 50));
    }

    assert.equal(receiver.getStatus().locked, true, 'Receiver must lock after 3 failed attempts');

    // Even with the CORRECT pairing code, locked receiver must reject connection
    await assert.rejects(() =>
      sendLocalPaths({
        host: '127.0.0.1',
        port: receiver.port,
        pairingCode: receiver.pairingCode,
        paths: [filePath],
      })
    );
  } finally {
    await receiver.stop();
    await fs.rm(srcDir, { recursive: true, force: true });
    await fs.rm(dstDir, { recursive: true, force: true });
  }
});

test('9. Path traversal and reserved Windows filenames are blocked or neutralized', async () => {
  const dstDir = await makeTempDir('lv-path-dst-');
  try {
    assert.throws(() => sanitizeRelativePath('../../Windows/System32/evil.dll'), /path traversal/i);
    assert.throws(() => sanitizeRelativePath('..\\evil.exe'), /path traversal/i);
    assert.throws(() => sanitizeRelativePath('C:/evil.exe'), /ổ đĩa/i);
    assert.throws(() => sanitizeRelativePath('foo\0bar.txt'), /NULL/i);

    const reservedSafe = await resolveSafeOutputPath(dstDir, 'CON.txt');
    assert.ok(path.basename(reservedSafe).startsWith('_CON'), 'Reserved device name must be prefixed');
    assert.ok(reservedSafe.startsWith(path.resolve(dstDir) + path.sep));
  } finally {
    await fs.rm(dstDir, { recursive: true, force: true });
  }
});

test('10. Local Web UI enforces token auth and supports direct streaming encrypted transfer', async () => {
  const dstDir = await makeTempDir('lv-ui-dst-');
  const ui = await startUiServer({ uiPort: 0, openBrowser: false });

  try {
    // Unauthenticated request MUST get 403
    const unauthRes = await fetch(`http://127.0.0.1:${ui.port}/api/status`);
    assert.equal(unauthRes.status, 403);

    // Start receiver via local UI API
    const startRes = await fetch(`http://127.0.0.1:${ui.port}/api/receiver/start`, {
      method: 'POST',
      headers: {
        'X-LanVault-Token': ui.token,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        destDir: dstDir,
        port: 0,
        discoverable: false,
      }),
    });
    const startData = await startRes.json();
    assert.equal(startData.ok, true);

    // Stream a binary file directly through /api/send/stream-file -> E2EE LAN -> receiver
    const payload = crypto.randomBytes(180 * 1024);
    const sendRes = await fetch(`http://127.0.0.1:${ui.port}/api/send/stream-file`, {
      method: 'POST',
      headers: {
        'X-LanVault-Token': ui.token,
        'X-Target-Host': '127.0.0.1',
        'X-Target-Port': String(startData.status.port),
        'X-Pairing-Code': encodeURIComponent(startData.status.pairingCode),
        'X-File-Name': encodeURIComponent('video-clip.bin'),
        'Content-Type': 'application/octet-stream',
      },
      body: payload,
    });
    const sendData = await sendRes.json();
    assert.equal(sendData.ok, true);
    assert.equal(sendData.summary.totalBytes, payload.length);

    const saved = await fs.readFile(path.join(dstDir, 'video-clip.bin'));
    assert.equal(sha256Buf(saved), sha256Buf(payload));

    // Also test rapid back-to-back empty (0-byte) file + another file via UI stream endpoint
    const emptyRes = await fetch(`http://127.0.0.1:${ui.port}/api/send/stream-file`, {
      method: 'POST',
      headers: {
        'X-LanVault-Token': ui.token,
        'X-Target-Host': '127.0.0.1',
        'X-Target-Port': String(startData.status.port),
        'X-Pairing-Code': encodeURIComponent(startData.status.pairingCode),
        'X-File-Name': encodeURIComponent('empty.txt'),
        'Content-Type': 'application/octet-stream',
      },
      body: Buffer.alloc(0),
    });
    const emptyData = await emptyRes.json();
    assert.equal(emptyData.ok, true);
    const savedEmpty = await fs.readFile(path.join(dstDir, 'empty.txt'));
    assert.equal(savedEmpty.length, 0);
  } finally {
    await ui.stop();
    await fs.rm(dstDir, { recursive: true, force: true });
  }
});
