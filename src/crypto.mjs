import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(crypto.scrypt);

export const PROTOCOL_MAGIC = Buffer.from('LANVAULT1', 'ascii'); // 9 bytes
export const PROTOCOL_VERSION = 0x01;

// DER SPKI prefix for a raw 32-byte X25519 public key (RFC 8410)
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

// Standard Crockford Base32 alphabet (32 chars => 5 bits per char, zero modulo bias;
// normalizing O->0 and I/L->1 prevents visual confusion when typing codes between two PCs).
const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

// scrypt cost parameters: N=32768 (~32 MiB RAM, ~60-120ms per handshake)
export const SCRYPT_PARAMS = {
  N: 32768,
  r: 8,
  p: 1,
  maxmem: 64 * 1024 * 1024,
};

export const DIR_C2S = 0x01;
export const DIR_S2C = 0x02;

// Record message types (encrypted inside AES-256-GCM payload)
export const MSG = {
  SESSION_MANIFEST: 0x10,
  FILE_HEADER: 0x11,
  FILE_CHUNK: 0x12,
  FILE_END: 0x13,
  FILE_ACK: 0x14,
  SESSION_DONE: 0x15,
  ERROR: 0x1f,
};

/**
 * Generates a cryptographically strong pairing code with 60 bits of entropy
 * formatted as XXXX-XXXX-XXXX (12 Crockford Base32 characters).
 */
export function generatePairingCode(groups = 3, groupLen = 4) {
  const totalChars = groups * groupLen;
  const randomBytes = crypto.randomBytes(totalChars);
  let raw = '';
  for (let i = 0; i < totalChars; i++) {
    // 256 is an exact multiple of 32 (256 / 32 = 8) => zero modulo bias!
    raw += CROCKFORD_ALPHABET[randomBytes[i] & 0x1f];
  }
  const parts = [];
  for (let i = 0; i < totalChars; i += groupLen) {
    parts.push(raw.slice(i, i + groupLen));
  }
  return parts.join('-');
}

/**
 * Normalizes a pairing code or custom passphrase.
 * For generated XXXX-XXXX-XXXX codes, strips spaces/hyphens and uppercases
 * while keeping custom passphrases case-sensitive if longer or containing symbols.
 */
export function normalizeSecret(secret) {
  if (typeof secret !== 'string') {
    throw new Error('Mã ghép nối không hợp lệ.');
  }
  const trimmed = secret.trim();
  if (trimmed.length < 8) {
    throw new Error('Mã ghép nối quá ngắn (cần tối thiểu 8 ký tự).');
  }
  // If it looks like a generated Crockford code (groups of alnum separated by hyphens/spaces)
  if (/^[0-9a-zA-Z]+(?:[-\s][0-9a-zA-Z]+)+$/.test(trimmed)) {
    return trimmed
      .toUpperCase()
      .replace(/[-\s]/g, '')
      .replace(/O/g, '0')
      .replace(/[IL]/g, '1');
  }
  return trimmed;
}

/**
 * Generates an ephemeral X25519 keypair and returns { privateKey, publicKeyRaw (32B) }.
 */
export function generateEphemeralKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  if (spkiDer.length !== 44 || !spkiDer.subarray(0, 12).equals(X25519_SPKI_PREFIX)) {
    throw new Error('Định dạng khóa công khai X25519 không mong đợi.');
  }
  return {
    privateKey,
    publicKeyRaw: Buffer.from(spkiDer.subarray(12)), // 32 bytes
  };
}

/**
 * Imports a raw 32-byte X25519 public key into a KeyObject.
 */
export function importX25519PublicKey(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw new Error('Khóa công khai X25519 phải dài đúng 32 byte.');
  }
  const spkiDer = Buffer.concat([X25519_SPKI_PREFIX, raw32]);
  return crypto.createPublicKey({
    key: spkiDer,
    format: 'der',
    type: 'spki',
  });
}

/**
 * Computes X25519 ECDH shared secret and rejects low-order all-zero results.
 */
export function computeEcdhSecret(privateKey, peerPublicKeyRaw) {
  const peerKey = importX25519PublicKey(peerPublicKeyRaw);
  const shared = crypto.diffieHellman({
    privateKey,
    publicKey: peerKey,
  });
  if (shared.length !== 32 || shared.equals(Buffer.alloc(32))) {
    shared.fill(0);
    throw new Error('Khóa chia sẻ ECDH không hợp lệ (nghi ngờ tấn công điểm bậc thấp).');
  }
  return shared;
}

/**
 * Computes the handshake transcript hash binding both sides' ephemeral keys and nonces.
 */
export function computeTranscriptHash(clientPub, clientNonce, serverPub, serverNonce) {
  return crypto
    .createHash('sha256')
    .update(PROTOCOL_MAGIC)
    .update(Buffer.from('-HANDSHAKE-V1', 'ascii'))
    .update(clientPub)
    .update(clientNonce)
    .update(serverPub)
    .update(serverNonce)
    .digest();
}

/**
 * Derives all session keys, nonce prefixes, auth key, and Short Authentication String (SAS)
 * from X25519 ECDH shared secret + scrypt(pairingCode, transcriptHash).
 */
export async function deriveSessionMaterial({
  ecdhSecret,
  pairingSecret,
  transcriptHash,
}) {
  const normalized = normalizeSecret(pairingSecret);
  const secretBuf = Buffer.from(normalized, 'utf8');
  let psk = null;
  let ikm = null;

  try {
    psk = await scryptAsync(secretBuf, transcriptHash, 32, SCRYPT_PARAMS);
    ikm = Buffer.concat([ecdhSecret, psk]);

    const hkdf = (info, len) =>
      Buffer.from(
        crypto.hkdfSync('sha256', ikm, transcriptHash, Buffer.from(info, 'ascii'), len)
      );

    const c2sKey = hkdf('LANVAULT1-C2S-KEY', 32);
    const s2cKey = hkdf('LANVAULT1-S2C-KEY', 32);
    const c2sNoncePrefix = hkdf('LANVAULT1-C2S-NONCE', 4);
    const s2cNoncePrefix = hkdf('LANVAULT1-S2C-NONCE', 4);
    const authKey = hkdf('LANVAULT1-AUTH-KEY', 32);
    const sasBytes = hkdf('LANVAULT1-SAS', 4);

    const sasHex = sasBytes.toString('hex').toUpperCase();
    const sas = `${sasHex.slice(0, 4)}-${sasHex.slice(4, 8)}`;

    return {
      c2sKey,
      s2cKey,
      c2sNoncePrefix,
      s2cNoncePrefix,
      authKey,
      sas,
    };
  } finally {
    secretBuf.fill(0);
    if (psk) psk.fill(0);
    if (ikm) ikm.fill(0);
  }
}

export function computeHandshakeMac(authKey, roleLabel, transcriptHash) {
  return crypto
    .createHmac('sha256', authKey)
    .update(Buffer.from(roleLabel, 'ascii'))
    .update(transcriptHash)
    .digest();
}

export function verifyMacConstantTime(received, expected) {
  if (!Buffer.isBuffer(received) || !Buffer.isBuffer(expected)) return false;
  if (received.length !== expected.length) return false;
  return crypto.timingSafeEqual(received, expected);
}

/**
 * Stateful AEAD cipher context for one direction (encrypt OR decrypt) using AES-256-GCM
 * with a strict 64-bit monotonic sequence counter and authenticated AAD.
 */
export class AeadChannel {
  constructor(key, noncePrefix, direction) {
    if (!Buffer.isBuffer(key) || key.length !== 32) {
      throw new Error('Khóa AES-256-GCM phải dài 32 byte.');
    }
    if (!Buffer.isBuffer(noncePrefix) || noncePrefix.length !== 4) {
      throw new Error('Nonce prefix phải dài 4 byte.');
    }
    this._key = Buffer.from(key);
    this._noncePrefix = Buffer.from(noncePrefix);
    this._direction = direction;
    this._seq = 0n;
    this._destroyed = false;
  }

  _nextNonceAndAad(ciphertextLen) {
    if (this._destroyed) {
      throw new Error('Kênh mã hóa đã bị hủy.');
    }
    if (this._seq >= 0xffffffffn) {
      throw new Error('Đã vượt quá giới hạn gói tin an toàn của phiên.');
    }
    const seq = this._seq;
    this._seq += 1n;

    const nonce = Buffer.allocUnsafe(12);
    this._noncePrefix.copy(nonce, 0);
    nonce.writeBigUInt64BE(seq, 4);

    const aad = Buffer.allocUnsafe(14);
    aad.writeUInt8(PROTOCOL_VERSION, 0);
    aad.writeUInt8(this._direction, 1);
    aad.writeBigUInt64BE(seq, 2);
    aad.writeUInt32BE(ciphertextLen, 10);

    return { nonce, aad };
  }

  /**
   * Encrypts (msgType, payload) -> { ciphertext, tag }
   */
  encryptRecord(msgType, payload = Buffer.alloc(0)) {
    const plaintext = Buffer.allocUnsafe(1 + payload.length);
    plaintext.writeUInt8(msgType, 0);
    if (payload.length > 0) {
      payload.copy(plaintext, 1);
    }

    const { nonce, aad } = this._nextNonceAndAad(plaintext.length);
    const cipher = crypto.createCipheriv('aes-256-gcm', this._key, nonce);
    cipher.setAAD(aad);

    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    plaintext.fill(0);

    return { ciphertext: encrypted, tag };
  }

  /**
   * Decrypts { ciphertext, tag } -> { msgType, payload }
   * Throws on any tampering, wrong key, replay, or out-of-order frame.
   */
  decryptRecord(ciphertext, tag) {
    if (!Buffer.isBuffer(ciphertext) || ciphertext.length < 1) {
      throw new Error('Bản mã không hợp lệ (rỗng).');
    }
    if (!Buffer.isBuffer(tag) || tag.length !== 16) {
      throw new Error('Thẻ xác thực GCM không hợp lệ.');
    }

    const { nonce, aad } = this._nextNonceAndAad(ciphertext.length);
    const decipher = crypto.createDecipheriv('aes-256-gcm', this._key, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);

    let plaintext;
    try {
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      throw new Error('Xác thực AES-256-GCM thất bại! Dữ liệu bị chỉnh sửa hoặc nghe lén can thiệp.');
    }

    const msgType = plaintext.readUInt8(0);
    const payload = Buffer.from(plaintext.subarray(1));
    plaintext.fill(0);

    return { msgType, payload };
  }

  destroy() {
    if (!this._destroyed) {
      this._key.fill(0);
      this._noncePrefix.fill(0);
      this._destroyed = true;
    }
  }
}

/**
 * Generates a secure random 256-bit hex token (e.g., for local UI CSRF protection).
 */
export function generateSessionToken() {
  return crypto.randomBytes(32).toString('hex');
}
