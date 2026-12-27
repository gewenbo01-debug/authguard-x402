import crypto from "node:crypto";
import { EVM_PAYMENT_CHAINS, LICENSE_SIGNING_SECRET, PAY_TO_ADDRESS, PRICING } from "./config.js";
import { buildAuthGuardKitFiles, buildSampleKitFiles } from "./kitFiles.js";

const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function buildZipBuffer(files = buildAuthGuardKitFiles(), rootDir = "authguard-auth-kit/") {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const file of files) {
    const nameBuf = Buffer.from(`${rootDir}${file.name}`, "utf8");
    const dataBuf = Buffer.from(file.content, "utf8");
    const crc = crc32(dataBuf);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0x5421, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(dataBuf.length, 18);
    local.writeUInt32LE(dataBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    nameBuf.copy(local, 30);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0x5421, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(dataBuf.length, 20);
    central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);

    localParts.push(local, dataBuf);
    centralParts.push(central);
    offset += local.length + dataBuf.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

export function buildSampleZipBuffer() {
  return buildZipBuffer(buildSampleKitFiles(), "authguard-sample-kit/");
}

export function getKitManifest() {
  const files = buildAuthGuardKitFiles();
  return {
    kitId: "authguard-auth-kit-v1.0",
    priceUsd: PRICING.kitUsd,
    filesCount: files.length,
    files: files.map((f) => ({ name: f.name, bytes: Buffer.byteLength(f.content, "utf8") })),
  };
}

export function signKitToken({ txHash, chain, symbol, amountUsd, ttlSec = 86400 * 30 }) {
  const payload = {
    txHash,
    chain,
    symbol,
    amountUsd,
    exp: Math.floor(Date.now() / 1000) + ttlSec,
  };
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", LICENSE_SIGNING_SECRET).update(encoded).digest("base64url");
  return `${encoded}.${sig}`;
}

export function verifyKitToken(token) {
  if (!token || typeof token !== "string" || !token.includes(".")) {
    return { valid: false, reason: "Malformed kit token" };
  }
  const [encoded, sig] = token.split(".");
  const expectedSig = crypto.createHmac("sha256", LICENSE_SIGNING_SECRET).update(encoded).digest("base64url");
  if (sig.length !== expectedSig.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig))) {
    return { valid: false, reason: "Invalid kit token signature" };
  }
  try {
    const payload = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) {
      return { valid: false, reason: "Kit token expired" };
    }
    return { valid: true, payload };
  } catch {
    return { valid: false, reason: "Corrupt kit token payload" };
  }
}

export function evaluateTransferReceipt({ receipt, chainKey }) {
  const chain = EVM_PAYMENT_CHAINS[chainKey];
  if (!chain) return { ok: false, reason: "Unsupported chain" };
  if (!receipt || receipt.status !== "0x1") return { ok: false, reason: "Transaction failed or pending" };

  const targetAddr = PAY_TO_ADDRESS.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const tokenMap = Object.fromEntries(Object.entries(chain.tokens).map(([sym, addr]) => [addr.toLowerCase(), sym]));

  for (const log of receipt.logs || []) {
    const addr = String(log.address || "").toLowerCase();
    const symbol = tokenMap[addr];
    if (!symbol) continue;
    const topics = log.topics || [];
    if (String(topics[0] || "").toLowerCase() !== TRANSFER_TOPIC) continue;
    const toTopic = String(topics[2] || "").toLowerCase().replace(/^0x/, "");
    if (toTopic !== targetAddr) continue;
    const rawUnits = BigInt(log.data || "0x0");
    const usd = Number(rawUnits) / 10 ** chain.decimals;
    if (usd >= PRICING.kitUsd - 0.01) {
      return { ok: true, chain: chainKey, symbol, amountUsd: usd };
    }
  }
  return { ok: false, reason: `No >= $${PRICING.kitUsd} USDC/USDT transfer to ${PAY_TO_ADDRESS} found` };
}

export async function verifyOnChainStablecoinOrder({ chain = "base", txHash = "" }) {
  const chainKey = String(chain || "base").toLowerCase();
  if (!EVM_PAYMENT_CHAINS[chainKey]) {
    return { status: 400, ok: false, error: `Unsupported chain '${chain}'` };
  }
  const cleanHash = String(txHash || "").trim();
  if (!/^0x[a-fA-F0-9]{64}$/.test(cleanHash)) {
    return { status: 400, ok: false, error: "Invalid EVM transaction hash (expected 0x + 64 hex chars)" };
  }
  const rpcUrl = EVM_PAYMENT_CHAINS[chainKey].rpc;
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [cleanHash] }),
  });
  const json = await res.json();
  const evalRes = evaluateTransferReceipt({ receipt: json.result, chainKey });
  if (!evalRes.ok) return { status: 402, ok: false, error: evalRes.reason };

  const token = signKitToken({ txHash: cleanHash, chain: chainKey, symbol: evalRes.symbol, amountUsd: evalRes.amountUsd });
  return {
    status: 200,
    ok: true,
    chain: chainKey,
    symbol: evalRes.symbol,
    amountUsd: evalRes.amountUsd,
    downloadUrl: `/api/download-kit?token=${encodeURIComponent(token)}`,
  };
}
