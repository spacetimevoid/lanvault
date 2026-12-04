#!/usr/bin/env node
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { generatePairingCode } from './crypto.mjs';
import {
  DEFAULT_TRANSFER_PORT,
  startDiscoveryListener,
} from './discovery.mjs';
import { sendLocalPaths, startReceiver } from './transfer.mjs';
import { startUiServer } from './ui-server.mjs';

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let u = 0;
  while (val >= 1024 && u < units.length - 1) {
    val /= 1024;
    u++;
  }
  return `${val.toFixed(2)} ${units[u]}`;
}

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function printHelp() {
  console.log(`
╔══════════════════════════════════════════════════════════════════╗
║   LanVault v1.0 — Chia sẻ file LAN mã hóa đầu cuối (Offline)    ║
║   X25519 ECDH + scrypt PSK + HKDF-SHA256 + AES-256-GCM          ║
╚══════════════════════════════════════════════════════════════════╝

Cách dùng:
  node src/cli.mjs ui [--port 49180] [--no-open]
      Mở giao diện Web cục bộ (chỉ chạy trên 127.0.0.1, kéo thả file)

  node src/cli.mjs receive [--dir ./received] [--port 49200] [--code XXXX-XXXX-XXXX] [--stealth]
      Bật chế độ NHẬN file trên máy này và tạo mã ghép nối 1 lần

  node src/cli.mjs send <IP[:PORT]> <file1> [file2/folder...] [--code XXXX-XXXX-XXXX]
      Mã hóa đầu cuối và GỬI file/thư mục tới máy nhận trong LAN

  node src/cli.mjs discover [--seconds 4]
      Quét tìm các máy nhận LanVault đang mở trong mạng LAN cục bộ
`);
}

async function runReceive(flags) {
  const destDir = path.resolve(flags.dir || path.join(process.cwd(), 'received'));
  const port = flags.port ? Number(flags.port) : DEFAULT_TRANSFER_PORT;
  const pairingCode = flags.code || generatePairingCode();
  const discoverable = !flags.stealth;
  const deviceName = flags.name || os.hostname();

  const receiver = await startReceiver({
    destDir,
    pairingCode,
    port,
    discoverable,
    deviceName,
    onEvent(ev) {
      switch (ev.type) {
        case 'listening': {
          console.log('\n[LanVault] Đang chờ nhận file (Mã hóa đầu cuối AES-256-GCM)...');
          console.log(`  • Thư mục lưu : ${ev.destDir}`);
          console.log(`  • Cổng LAN    : ${ev.port}`);
          console.log(`  • Tự phát hiện: ${ev.discoverable ? 'Bật (UDP LAN)' : 'Tắt (Ẩn danh)'}`);
          if (ev.addresses.length > 0) {
            console.log('  • Địa chỉ IP  :');
            for (const a of ev.addresses) {
              console.log(`      - ${a.address}:${ev.port} (${a.interfaceName})`);
            }
          } else {
            console.log(`  • Địa chỉ IP  : 127.0.0.1:${ev.port}`);
          }
          console.log('\n  ┌────────────────────────────────────────────┐');
          console.log(`  │  MÃ GHÉP NỐI:  ${ev.pairingCode.padEnd(26)}  │`);
          console.log('  └────────────────────────────────────────────┘');
          console.log('  (Nhập mã này trên máy gửi. Nhấn Ctrl+C để dừng.)\n');
          break;
        }
        case 'authenticated':
          console.log(
            `\n[Bảo mật] Đã xác thực máy gửi (${ev.remoteIp}) | Mã phiên (SAS): ${ev.sas}`
          );
          break;
        case 'auth_failed':
          console.error(
            `[CẢNH BÁO BẢO MẬT] Xác thực thất bại từ ${ev.remoteIp} (${ev.failedAuthCount}/${ev.maxFailedAuth}): ${ev.message}`
          );
          break;
        case 'session_locked':
          console.error(`\n[KHÓA PHIÊN] ${ev.reason}`);
          break;
        case 'file_start':
          console.log(
            `  ↓ Đang nhận (${ev.index}/${ev.fileCount}): ${ev.relPath} (${formatBytes(ev.size)})`
          );
          break;
        case 'progress': {
          const pct =
            ev.totalExpectedBytes > 0
              ? ((ev.totalBytes / ev.totalExpectedBytes) * 100).toFixed(1)
              : '100.0';
          process.stdout.write(
            `\r    Tiến độ: ${pct}% (${formatBytes(ev.totalBytes)}/${formatBytes(ev.totalExpectedBytes)}) — ${formatBytes(ev.speedBps)}/s   `
          );
          break;
        }
        case 'file_complete':
          process.stdout.write('\n');
          console.log(`  ✓ Đã lưu & khớp SHA-256: ${ev.savedPath}`);
          break;
        case 'transfer_complete':
          console.log(
            `\n[Hoàn tất] Đã nhận ${ev.fileCount} file (${formatBytes(ev.totalBytes)}) trong ${ev.durationSec}s (${formatBytes(ev.avgSpeedBps)}/s).\n`
          );
          break;
        case 'transfer_error':
          process.stdout.write('\n');
          console.error(`[Lỗi truyền file] ${ev.message}\n`);
          break;
      }
    },
  });

  process.on('SIGINT', async () => {
    console.log('\nĐang dừng LanVault và xóa khóa phiên khỏi bộ nhớ...');
    await receiver.stop();
    process.exit(0);
  });
}

async function runSend(positional, flags) {
  if (positional.length < 2) {
    console.error('Thiếu tham số! Ví dụ: node src/cli.mjs send 192.168.1.10 ./tailieu.pdf');
    process.exit(1);
  }

  const target = positional[0];
  const filePaths = positional.slice(1);
  let host = target;
  let port = flags.port ? Number(flags.port) : DEFAULT_TRANSFER_PORT;
  if (target.includes(':')) {
    const [h, p] = target.split(':');
    host = h;
    port = Number(p);
  }

  let pairingCode = flags.code;
  if (!pairingCode) {
    const rl = readline.createInterface({ input, output });
    pairingCode = (await rl.question('Nhập Mã ghép nối hiển thị trên máy nhận: ')).trim();
    rl.close();
  }

  await sendLocalPaths({
    host,
    port,
    pairingCode,
    paths: filePaths,
    onEvent(ev) {
      switch (ev.type) {
        case 'connecting':
          console.log(`[LanVault] Đang kết nối tới ${ev.host}:${ev.port}...`);
          break;
        case 'authenticated':
          console.log(
            `[Bảo mật] Kết nối E2EE thành công (AES-256-GCM) | Mã phiên (SAS): ${ev.sas}`
          );
          break;
        case 'file_start':
          console.log(
            `  ↑ Đang gửi (${ev.index}/${ev.fileCount}): ${ev.relPath} (${formatBytes(ev.size)})`
          );
          break;
        case 'progress': {
          const pct =
            ev.totalExpectedBytes > 0
              ? ((ev.totalBytes / ev.totalExpectedBytes) * 100).toFixed(1)
              : '100.0';
          process.stdout.write(
            `\r    Tiến độ: ${pct}% (${formatBytes(ev.totalBytes)}/${formatBytes(ev.totalExpectedBytes)}) — ${formatBytes(ev.speedBps)}/s   `
          );
          break;
        }
        case 'file_complete':
          process.stdout.write('\n');
          console.log(`  ✓ Máy nhận đã xác nhận SHA-256: ${ev.relPath}`);
          break;
        case 'transfer_complete':
          console.log(
            `\n[Hoàn tất] Đã gửi ${ev.fileCount} file (${formatBytes(ev.totalBytes)}) trong ${ev.durationSec}s (${formatBytes(ev.avgSpeedBps)}/s).`
          );
          break;
      }
    },
  });
}

async function runDiscover(flags) {
  const seconds = Math.max(1, Number(flags.seconds || 4));
  console.log(`[LanVault] Đang quét các máy nhận trong mạng LAN (${seconds} giây)...`);
  const listener = startDiscoveryListener();
  await new Promise((r) => setTimeout(r, seconds * 1000));
  const peers = listener.getPeers();
  listener.stop();

  if (peers.length === 0) {
    console.log('Không tìm thấy máy nhận nào đang phát tín hiệu UDP trong LAN.');
    console.log('(Bạn vẫn có thể nhập trực tiếp IP:Port của máy nhận nếu tường lửa chặn UDP.)');
  } else {
    console.log(`\nTìm thấy ${peers.length} máy nhận:`);
    for (const p of peers) {
      console.log(`  • ${p.name} — ${p.ip}:${p.port}`);
    }
  }
}

async function main() {
  const [, , cmd, ...rest] = process.argv;
  const { positional, flags } = parseFlags(rest);

  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }

  try {
    if (cmd === 'receive' || cmd === 'recv') {
      await runReceive(flags);
    } else if (cmd === 'send') {
      await runSend(positional, flags);
    } else if (cmd === 'discover' || cmd === 'scan') {
      await runDiscover(flags);
    } else if (cmd === 'ui') {
      const uiPort = flags.port ? Number(flags.port) : 0;
      const openBrowser = !flags['no-open'];
      await startUiServer({ uiPort, openBrowser });
    } else {
      console.error(`Lệnh không hợp lệ: "${cmd}"`);
      printHelp();
      process.exit(1);
    }
  } catch (err) {
    console.error(`\n[LỖI] ${err.message}`);
    process.exit(1);
  }
}

main();
