// Pure BigInt IPv4 & IPv6 CIDR parser and optimal prefix aggregator (zero dependencies)

const V4_MAX = (1n << 32n) - 1n;
const V6_MAX = (1n << 128n) - 1n;

function parseIpv4(str) {
  const parts = str.split(".");
  if (parts.length !== 4) return null;
  let val = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = (val << 8n) | BigInt(n);
  }
  return val;
}

function formatIpv4(num) {
  return [
    Number((num >> 24n) & 255n),
    Number((num >> 16n) & 255n),
    Number((num >> 8n) & 255n),
    Number(num & 255n),
  ].join(".");
}

function parseIpv6(str) {
  if (!str.includes(":")) return null;
  let work = str;
  // Support embedded IPv4 suffix (e.g. ::ffff:192.0.2.1)
  if (work.includes(".")) {
    const lastColon = work.lastIndexOf(":");
    const v4Val = parseIpv4(work.slice(lastColon + 1));
    if (v4Val === null) return null;
    const hi = Number((v4Val >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4Val & 0xffffn).toString(16);
    work = `${work.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = work.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && left.length + right.length >= 8) return null;
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  const groups = [...left, ...Array(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;
  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(parseInt(g, 16));
  }
  return val;
}

function formatIpv6(num) {
  const groups = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((num >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  // Compress longest run of zeros (>= 2) per RFC 5952
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === "0") {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen >= 2) {
    const before = groups.slice(0, bestStart).join(":");
    const after = groups.slice(bestStart + bestLen).join(":");
    return `${before}::${after}`;
  }
  return groups.join(":");
}

function parseEntry(token) {
  const parts = token.split("/");
  if (parts.length > 2) return null;
  const ipStr = parts[0].trim();
  const hasPrefix = parts.length === 2;
  const rawPrefix = hasPrefix ? parts[1].trim() : "";

  if (ipStr.includes(":")) {
    const val = parseIpv6(ipStr);
    if (val === null) return null;
    const prefix = hasPrefix ? (/^\d{1,3}$/.test(rawPrefix) ? Number(rawPrefix) : -1) : 128;
    if (prefix < 0 || prefix > 128) return null;
    const hostBits = BigInt(128 - prefix);
    const start = hostBits === 0n ? val : (val >> hostBits) << hostBits;
    const end = hostBits === 0n ? val : start | ((1n << hostBits) - 1n);
    return { family: 6, start, end };
  }

  const val = parseIpv4(ipStr);
  if (val === null) return null;
  const prefix = hasPrefix ? (/^\d{1,2}$/.test(rawPrefix) ? Number(rawPrefix) : -1) : 32;
  if (prefix < 0 || prefix > 32) return null;
  const hostBits = BigInt(32 - prefix);
  const start = hostBits === 0n ? val : (val >> hostBits) << hostBits;
  const end = hostBits === 0n ? val : start | ((1n << hostBits) - 1n);
  return { family: 4, start, end };
}

function aggregateIntervals(intervals, totalBits, formatter) {
  if (!intervals.length) return [];
  const sorted = [...intervals].sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : a.end < b.end ? -1 : a.end > b.end ? 1 : 0));
  const merged = [];
  for (const cur of sorted) {
    if (!merged.length || cur.start > merged[merged.length - 1].end + 1n) {
      merged.push({ start: cur.start, end: cur.end });
    } else if (cur.end > merged[merged.length - 1].end) {
      merged[merged.length - 1].end = cur.end;
    }
  }

  const maxVal = totalBits === 32 ? V4_MAX : V6_MAX;
  const out = [];
  for (const seg of merged) {
    let cur = seg.start;
    const end = seg.end > maxVal ? maxVal : seg.end;
    while (cur <= end) {
      let hostBits = 0;
      while (hostBits < totalBits) {
        const nextBits = hostBits + 1;
        const blockSize = 1n << BigInt(nextBits);
        if ((cur & (blockSize - 1n)) !== 0n) break;
        if (cur + blockSize - 1n > end) break;
        hostBits = nextBits;
      }
      const prefix = totalBits - hostBits;
      out.push(`${formatter(cur)}/${prefix}`);
      cur += 1n << BigInt(hostBits);
    }
  }
  return out;
}

export function mergeCidrs(rawText) {
  const lines = String(rawText || "").split(/\r?\n/);
  const v4 = [];
  const v6 = [];
  const invalid = [];
  let inputCount = 0;

  lines.forEach((rawLine, idx) => {
    const clean = rawLine.split("#")[0].split("//")[0].split(";")[0].trim();
    if (!clean) return;
    // Allow comma/whitespace separated tokens on a single line
    for (const token of clean.split(/[\s,]+/)) {
      if (!token) continue;
      inputCount += 1;
      const parsed = parseEntry(token);
      if (!parsed) {
        invalid.push(`第 ${idx + 1} 行: ${token}`);
      } else if (parsed.family === 4) {
        v4.push(parsed);
      } else {
        v6.push(parsed);
      }
    }
  });

  const ipv4 = aggregateIntervals(v4, 32, formatIpv4);
  const ipv6 = aggregateIntervals(v6, 128, formatIpv6);

  return {
    ipv4,
    ipv6,
    invalid,
    inputCount,
    outputCount: ipv4.length + ipv6.length,
  };
}
