import dgram from 'node:dgram';
import os from 'node:os';

export const DEFAULT_TRANSFER_PORT = 49200;
export const DEFAULT_DISCOVERY_PORT = 49201;
const BEACON_MAGIC = 'LV1';

function ipv4ToInt(ip) {
  return ip
    .split('.')
    .reduce((acc, octet) => ((acc << 8) | (parseInt(octet, 10) & 0xff)) >>> 0, 0);
}

function intToIpv4(num) {
  return [
    (num >>> 24) & 0xff,
    (num >>> 16) & 0xff,
    (num >>> 8) & 0xff,
    num & 0xff,
  ].join('.');
}

/**
 * Returns active non-internal IPv4 interfaces with their directed broadcast addresses.
 */
export function getLocalLanAddresses() {
  const ifaces = os.networkInterfaces();
  const result = [];
  for (const [name, entries] of Object.entries(ifaces)) {
    if (!entries) continue;
    for (const info of entries) {
      if (info.family !== 'IPv4' || info.internal) continue;
      if (info.address.startsWith('169.254.')) continue; // skip APIPA link-local
      let broadcast = '255.255.255.255';
      if (info.netmask) {
        const ipInt = ipv4ToInt(info.address);
        const maskInt = ipv4ToInt(info.netmask);
        const bcastInt = (ipInt | (~maskInt >>> 0)) >>> 0;
        broadcast = intToIpv4(bcastInt);
      }
      result.push({
        interfaceName: name,
        address: info.address,
        netmask: info.netmask || '',
        broadcast,
      });
    }
  }
  return result;
}

/**
 * Broadcasts a minimal, non-sensitive LAN discovery beacon while the receiver is listening.
 * NEVER includes pairing codes, filenames, or secrets.
 */
export function startBeacon({
  sessionId,
  name = os.hostname(),
  tcpPort,
  discoveryPort = DEFAULT_DISCOVERY_PORT,
  intervalMs = 1500,
}) {
  const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  let timer = null;
  let stopped = false;

  const payload = Buffer.from(
    JSON.stringify({
      magic: BEACON_MAGIC,
      id: sessionId,
      name: String(name || os.hostname()).slice(0, 48),
      port: tcpPort,
    }),
    'utf8'
  );

  const sendOnce = () => {
    if (stopped) return;
    const targets = new Set(['255.255.255.255']);
    for (const iface of getLocalLanAddresses()) {
      if (iface.broadcast) targets.add(iface.broadcast);
    }
    for (const addr of targets) {
      try {
        socket.send(payload, 0, payload.length, discoveryPort, addr, () => {});
      } catch {
        // Ignore transient network errors on disconnected adapters
      }
    }
  };

  socket.on('error', () => {
    // Non-fatal: manual IP:Port always works even if UDP broadcast is restricted
  });

  socket.bind(0, () => {
    if (stopped) return;
    try {
      socket.setBroadcast(true);
    } catch {
      // ignore
    }
    sendOnce();
    timer = setInterval(sendOnce, intervalMs);
    timer.unref?.();
  });

  return {
    stop() {
      if (stopped) return;
      stopped = true;
      if (timer) clearInterval(timer);
      try {
        socket.close();
      } catch {
        // ignore
      }
    },
  };
}

/**
 * Listens for active LanVault receivers on the local LAN.
 */
export function startDiscoveryListener({
  discoveryPort = DEFAULT_DISCOVERY_PORT,
  ttlMs = 6000,
  onPeersChanged,
} = {}) {
  const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  const peers = new Map();
  let stopped = false;

  const getPeers = () =>
    Array.from(peers.values())
      .map(({ id, name, ip, port, lastSeen }) => ({ id, name, ip, port, lastSeen }))
      .sort((a, b) => a.name.localeCompare(b.name));

  const notify = () => {
    if (typeof onPeersChanged === 'function') {
      onPeersChanged(getPeers());
    }
  };

  socket.on('message', (msg, rinfo) => {
    if (msg.length > 512) return;
    try {
      const data = JSON.parse(msg.toString('utf8'));
      if (data?.magic !== BEACON_MAGIC) return;
      if (typeof data.id !== 'string' || data.id.length > 64) return;
      const port = Number(data.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) return;

      const key = `${rinfo.address}:${port}:${data.id}`;
      const isNew = !peers.has(key);
      peers.set(key, {
        id: data.id,
        name: String(data.name || 'Máy nhận').slice(0, 48),
        ip: rinfo.address,
        port,
        lastSeen: Date.now(),
      });
      if (isNew) notify();
    } catch {
      // Ignore malformed UDP packets
    }
  });

  socket.on('error', () => {
    // Non-fatal if another instance already holds UDP port or firewall blocks UDP
  });

  socket.bind(discoveryPort);

  const pruneTimer = setInterval(() => {
    const now = Date.now();
    let changed = false;
    for (const [key, peer] of peers.entries()) {
      if (now - peer.lastSeen > ttlMs) {
        peers.delete(key);
        changed = true;
      }
    }
    if (changed) notify();
  }, 2000);
  pruneTimer.unref?.();

  return {
    getPeers,
    stop() {
      if (stopped) return;
      stopped = true;
      clearInterval(pruneTimer);
      try {
        socket.close();
      } catch {
        // ignore
      }
    },
  };
}
