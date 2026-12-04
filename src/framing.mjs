import {
  PROTOCOL_MAGIC,
  DIR_C2S,
  DIR_S2C,
  generateEphemeralKeyPair,
  computeEcdhSecret,
  computeTranscriptHash,
  deriveSessionMaterial,
  computeHandshakeMac,
  verifyMacConstantTime,
  AeadChannel,
} from './crypto.mjs';
import crypto from 'node:crypto';

export const MAX_RECORD_SIZE = 512 * 1024; // 512 KiB strict upper bound
export const HANDSHAKE_TIMEOUT_MS = 15000;

/**
 * Buffered exact-byte reader over a Node.js net.Socket with backpressure support.
 */
export class SocketReader {
  constructor(socket) {
    this.socket = socket;
    this.chunks = [];
    this.bufferedBytes = 0;
    this.ended = false;
    this.error = null;
    this.waiter = null;

    this._onData = (chunk) => {
      this.chunks.push(chunk);
      this.bufferedBytes += chunk.length;
      if (this.bufferedBytes > 2 * 1024 * 1024) {
        this.socket.pause();
      }
      this._tryResolve();
    };

    this._onEnd = () => {
      this.ended = true;
      this._tryResolve();
    };

    this._onClose = () => {
      this.ended = true;
      this._tryResolve();
    };

    this._onError = (err) => {
      this.error = err;
      this._tryResolve();
    };

    socket.on('data', this._onData);
    socket.on('end', this._onEnd);
    socket.on('close', this._onClose);
    socket.on('error', this._onError);
  }

  _tryResolve() {
    if (!this.waiter) return;
    const { needed, resolve, reject, timer } = this.waiter;

    if (this.bufferedBytes >= needed) {
      this.waiter = null;
      if (timer) clearTimeout(timer);
      resolve(this._consume(needed));
      return;
    }

    if (this.error) {
      this.waiter = null;
      if (timer) clearTimeout(timer);
      reject(this.error);
      return;
    }

    if (this.ended) {
      this.waiter = null;
      if (timer) clearTimeout(timer);
      reject(new Error('Kết nối đã bị đóng bất ngờ.'));
    }
  }

  _consume(n) {
    if (n === 0) return Buffer.alloc(0);
    const out = Buffer.allocUnsafe(n);
    let offset = 0;
    while (offset < n) {
      const head = this.chunks[0];
      const need = n - offset;
      if (head.length <= need) {
        head.copy(out, offset);
        offset += head.length;
        this.chunks.shift();
      } else {
        head.copy(out, offset, 0, need);
        this.chunks[0] = head.subarray(need);
        offset += need;
      }
    }
    this.bufferedBytes -= n;
    if (this.bufferedBytes < 512 * 1024 && !this.socket.destroyed) {
      this.socket.resume();
    }
    return out;
  }

  readExact(n, timeoutMs = 0) {
    if (this.bufferedBytes >= n) {
      return Promise.resolve(this._consume(n));
    }
    if (this.error) {
      return Promise.reject(this.error);
    }
    if (this.ended) {
      return Promise.reject(new Error('Kết nối đã bị đóng bất ngờ.'));
    }
    return new Promise((resolve, reject) => {
      let timer = null;
      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          if (this.waiter && this.waiter.reject === reject) {
            this.waiter = null;
            reject(new Error('Hết thời gian chờ dữ liệu từ đối tác.'));
          }
        }, timeoutMs);
      }
      this.waiter = { needed: n, resolve, reject, timer };
    });
  }

  cleanup() {
    this.socket.off('data', this._onData);
    this.socket.off('end', this._onEnd);
    this.socket.off('close', this._onClose);
    this.socket.off('error', this._onError);
  }
}

export async function writeBuffer(socket, buf) {
  if (socket.destroyed) {
    throw new Error('Không thể ghi dữ liệu: kết nối đã đóng.');
  }
  const ok = socket.write(buf);
  if (ok) return;
  await new Promise((resolve, reject) => {
    const onDrain = () => {
      cleanup();
      resolve();
    };
    const onErr = (err) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error('Kết nối đã đóng khi đang gửi dữ liệu.'));
    };
    const cleanup = () => {
      socket.off('drain', onDrain);
      socket.off('error', onErr);
      socket.off('close', onClose);
    };
    socket.once('drain', onDrain);
    socket.once('error', onErr);
    socket.once('close', onClose);
  });
}

/**
 * Authenticated, end-to-end encrypted bidirectional connection.
 */
export class SecureConnection {
  constructor(socket, reader, sendChannel, recvChannel, sas) {
    this.socket = socket;
    this.reader = reader;
    this.sendChannel = sendChannel;
    this.recvChannel = recvChannel;
    this.sas = sas;
    this.closed = false;
  }

  async sendRecord(msgType, payload = Buffer.alloc(0)) {
    if (payload.length + 1 > MAX_RECORD_SIZE) {
      throw new Error('Kích thước bản ghi vượt quá giới hạn cho phép.');
    }
    const { ciphertext, tag } = this.sendChannel.encryptRecord(msgType, payload);
    const frame = Buffer.allocUnsafe(4 + ciphertext.length + 16);
    frame.writeUInt32BE(ciphertext.length, 0);
    ciphertext.copy(frame, 4);
    tag.copy(frame, 4 + ciphertext.length);
    await writeBuffer(this.socket, frame);
  }

  async sendJson(msgType, obj) {
    const payload = Buffer.from(JSON.stringify(obj), 'utf8');
    await this.sendRecord(msgType, payload);
  }

  async recvRecord(timeoutMs = 0) {
    const header = await this.reader.readExact(4, timeoutMs);
    const ciphertextLen = header.readUInt32BE(0);
    if (ciphertextLen < 1 || ciphertextLen > MAX_RECORD_SIZE) {
      throw new Error(`Kích thước gói tin mã hóa không hợp lệ (${ciphertextLen} bytes).`);
    }
    const body = await this.reader.readExact(ciphertextLen + 16, timeoutMs);
    const ciphertext = body.subarray(0, ciphertextLen);
    const tag = body.subarray(ciphertextLen);
    return this.recvChannel.decryptRecord(ciphertext, tag);
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.sendChannel.destroy();
    this.recvChannel.destroy();
    this.reader.cleanup();
    if (!this.socket.destroyed) {
      this.socket.end();
    }
  }

  destroy() {
    if (this.closed) return;
    this.closed = true;
    this.sendChannel.destroy();
    this.recvChannel.destroy();
    this.reader.cleanup();
    if (!this.socket.destroyed) {
      this.socket.destroy();
    }
  }
}

/**
 * Client-side (Sender) E2EE handshake:
 * 1. Sends ClientHello: MAGIC (9B) | c_pub (32B) | c_nonce (32B)
 * 2. Receives ServerHello: MAGIC (9B) | s_pub (32B) | s_nonce (32B) | server_mac (32B)
 * 3. Verifies server_mac (proves peer knows pairingSecret AND mitigates MITM)
 * 4. Sends ClientAuth: client_mac (32B)
 */
export async function performClientHandshake(socket, pairingSecret) {
  const reader = new SocketReader(socket);
  const { privateKey, publicKeyRaw: cPub } = generateEphemeralKeyPair();
  const cNonce = crypto.randomBytes(32);

  let ecdhSecret = null;
  let material = null;

  try {
    const clientHello = Buffer.concat([PROTOCOL_MAGIC, cPub, cNonce]);
    await writeBuffer(socket, clientHello);

    const serverHello = await reader.readExact(9 + 32 + 32 + 32, HANDSHAKE_TIMEOUT_MS);
    const magic = serverHello.subarray(0, 9);
    if (!magic.equals(PROTOCOL_MAGIC)) {
      throw new Error('Giao thức đối tác không khớp (không phải LanVault v1).');
    }
    const sPub = serverHello.subarray(9, 41);
    const sNonce = serverHello.subarray(41, 73);
    const serverMac = serverHello.subarray(73, 105);

    ecdhSecret = computeEcdhSecret(privateKey, sPub);
    const transcriptHash = computeTranscriptHash(cPub, cNonce, sPub, sNonce);
    material = await deriveSessionMaterial({
      ecdhSecret,
      pairingSecret,
      transcriptHash,
    });

    const expectedServerMac = computeHandshakeMac(
      material.authKey,
      'SERVER-AUTH',
      transcriptHash
    );
    if (!verifyMacConstantTime(serverMac, expectedServerMac)) {
      throw new Error('Xác thực thất bại! Sai mã ghép nối hoặc phát hiện tấn công xen giữa (MITM).');
    }

    const clientMac = computeHandshakeMac(
      material.authKey,
      'CLIENT-AUTH',
      transcriptHash
    );
    await writeBuffer(socket, clientMac);

    const sendChannel = new AeadChannel(material.c2sKey, material.c2sNoncePrefix, DIR_C2S);
    const recvChannel = new AeadChannel(material.s2cKey, material.s2cNoncePrefix, DIR_S2C);
    const sas = material.sas;

    return new SecureConnection(socket, reader, sendChannel, recvChannel, sas);
  } catch (err) {
    reader.cleanup();
    if (!socket.destroyed) socket.destroy();
    throw err;
  } finally {
    if (ecdhSecret) ecdhSecret.fill(0);
    if (material) {
      material.c2sKey.fill(0);
      material.s2cKey.fill(0);
      material.c2sNoncePrefix.fill(0);
      material.s2cNoncePrefix.fill(0);
      material.authKey.fill(0);
    }
  }
}

/**
 * Server-side (Receiver) E2EE handshake.
 */
export async function performServerHandshake(socket, pairingSecret) {
  const reader = new SocketReader(socket);
  const { privateKey, publicKeyRaw: sPub } = generateEphemeralKeyPair();
  const sNonce = crypto.randomBytes(32);

  let ecdhSecret = null;
  let material = null;

  try {
    const clientHello = await reader.readExact(9 + 32 + 32, HANDSHAKE_TIMEOUT_MS);
    const magic = clientHello.subarray(0, 9);
    if (!magic.equals(PROTOCOL_MAGIC)) {
      throw new Error('Gói tin khởi tạo không hợp lệ.');
    }
    const cPub = clientHello.subarray(9, 41);
    const cNonce = clientHello.subarray(41, 73);

    ecdhSecret = computeEcdhSecret(privateKey, cPub);
    const transcriptHash = computeTranscriptHash(cPub, cNonce, sPub, sNonce);
    material = await deriveSessionMaterial({
      ecdhSecret,
      pairingSecret,
      transcriptHash,
    });

    const serverMac = computeHandshakeMac(
      material.authKey,
      'SERVER-AUTH',
      transcriptHash
    );
    const serverHello = Buffer.concat([PROTOCOL_MAGIC, sPub, sNonce, serverMac]);
    await writeBuffer(socket, serverHello);

    const clientMac = await reader.readExact(32, HANDSHAKE_TIMEOUT_MS);
    const expectedClientMac = computeHandshakeMac(
      material.authKey,
      'CLIENT-AUTH',
      transcriptHash
    );
    if (!verifyMacConstantTime(clientMac, expectedClientMac)) {
      throw new Error('Xác thực máy gửi thất bại! Sai mã ghép nối hoặc có dấu hiệu giả mạo.');
    }

    const sendChannel = new AeadChannel(material.s2cKey, material.s2cNoncePrefix, DIR_S2C);
    const recvChannel = new AeadChannel(material.c2sKey, material.c2sNoncePrefix, DIR_C2S);
    const sas = material.sas;

    return new SecureConnection(socket, reader, sendChannel, recvChannel, sas);
  } catch (err) {
    reader.cleanup();
    if (!socket.destroyed) socket.destroy();
    throw err;
  } finally {
    if (ecdhSecret) ecdhSecret.fill(0);
    if (material) {
      material.c2sKey.fill(0);
      material.s2cKey.fill(0);
      material.c2sNoncePrefix.fill(0);
      material.s2cNoncePrefix.fill(0);
      material.authKey.fill(0);
    }
  }
}
