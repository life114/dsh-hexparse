/**
 * dsh-hexparse — agent tools for hex / byte reverse analysis and IPv6 parsing.
 * Read-only: no file writes, no network access.
 */
import iconv from 'iconv-lite';
import fs from 'node:fs/promises';

export const inject = ['tools', 'connection'];

/* ---------------- shared helpers ---------------- */

const MAX_FILE = 256 * 1024 * 1024;
const ENCODINGS = ['utf8', 'gbk', 'big5', 'shift_jis', 'euc-kr', 'utf16le', 'utf16be', 'latin1'];

function textBlock(t) { return [{ type: 'text', text: t }]; }

function bytesToHexSpaced(buf) {
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(' ');
}

function asciiOf(buf) {
  let s = '';
  for (const b of buf) s += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.';
  return s;
}

function hexdumpLines(buf, baseOffset, width) {
  const lines = [];
  for (let i = 0; i < buf.length; i += width) {
    const chunk = buf.subarray(i, Math.min(i + width, buf.length));
    const hex = Array.from(chunk, (b) => b.toString(16).padStart(2, '0').toUpperCase())
      .join(' ').padEnd(width * 3 - 1);
    lines.push(`${(baseOffset + i).toString(16).padStart(8, '0')}  ${hex}  |${asciiOf(chunk)}|`);
  }
  return lines.join('\n');
}

function encodeText(input, encoding) {
  const enc = encoding || 'utf8';
  if (enc === 'utf8') return Buffer.from(input, 'utf8');
  if (enc === 'utf16le') return Buffer.from(input, 'utf16le');
  if (enc === 'utf16be') {
    const b = Buffer.from(input, 'utf16le');
    for (let i = 0; i + 1 < b.length; i += 2) { const t = b[i]; b[i] = b[i + 1]; b[i + 1] = t; }
    return b;
  }
  if (enc === 'latin1') return Buffer.from(input, 'latin1');
  return iconv.encode(input, enc);
}

function decodeBytes(buf, encoding) {
  const enc = encoding || 'utf8';
  if (enc === 'utf8') return new TextDecoder('utf-8', { fatal: false }).decode(buf);
  if (enc === 'utf16le') return new TextDecoder('utf-16le', { fatal: false }).decode(buf);
  if (enc === 'utf16be') return new TextDecoder('utf-16be', { fatal: false }).decode(buf);
  if (enc === 'latin1') return buf.toString('latin1');
  return iconv.decode(buf, enc);
}

function styleBytes(buf, style, upper) {
  const U = upper !== false;
  const hx = (b) => (U ? b.toString(16).toUpperCase() : b.toString(16)).padStart(2, '0');
  const arr = Array.from(buf);
  switch (style) {
    case 'compact': return arr.map(hx).join('');
    case 'csharp': return arr.map((b) => `0x${hx(b)}`).join(', ');
    case 'js': return arr.map((b) => `\\x${hx(b)}`).join('');
    case 'ida': return arr.map((b) => `${hx(b)}h`).join(' ');
    case 'csv': return arr.join(',');
    case 'spaced':
    default: return arr.map(hx).join(' ');
  }
}

/* hex token parser: "38 84 0C ?? 75" / "0x38,0x84" / "38h 84h" -> bytes with wildcards */
function parseHexPattern(input) {
  let cleaned = input
    .replace(/0[xX]/g, ' ')
    .replace(/\b([0-9A-Fa-f]{1,2})[hH]\b/g, ' $1 ')
    .replace(/\\x/gi, ' ')
    .replace(/[,;:{}()\[\]<>"']/g, ' ');
  const tokens = cleaned.split(/\s+/).filter(Boolean);
  const bytes = [];
  for (const t of tokens) {
    if (t === '??' || t === '?') { bytes.push(-1); continue; }
    if (/^[0-9A-Fa-f]{1,2}$/.test(t)) { bytes.push(parseInt(t, 16)); continue; }
    throw new Error(`无法解析的 token「${t}」：期望 00-FF、?? 通配、0xNN 或 NNh`);
  }
  if (bytes.length === 0) throw new Error('pattern 为空');
  return bytes;
}

/* source snippet -> byte literals (auto-detect format) */
function extractBytesFromSource(input) {
  let m = [...input.matchAll(/\\x([0-9A-Fa-f]{2})/g)];
  if (m.length >= 1) return { buf: Buffer.from(m.map((x) => parseInt(x[1], 16))), format: `转义序列 \\xNN（${m.length} 处）` };

  m = [...input.matchAll(/0[xX]([0-9A-Fa-f]{1,2})\b/g)];
  if (m.length >= 1) return { buf: Buffer.from(m.map((x) => parseInt(x[1], 16))), format: `0xNN 字面量（${m.length} 处，C/C#/Java/JS/Python 数组）` };

  m = [...input.matchAll(/\b([0-9A-Fa-f]{1,2})[hH]\b(?=\s|$|,)/g)];
  if (m.length >= 1) return { buf: Buffer.from(m.map((x) => parseInt(x[1], 16))), format: `IDA 风格 NNh（${m.length} 处）` };

  const stripped = input.replace(/[\s,;:]/g, '');
  if (/^([0-9A-Fa-f]{2})+$/.test(stripped) && stripped.length >= 2) {
    const arr = [];
    for (let i = 0; i < stripped.length; i += 2) arr.push(parseInt(stripped.slice(i, i + 2), 16));
    return { buf: Buffer.from(arr), format: '纯十六进制串' };
  }

  const dec = input.split(/[\s,;]+/).filter(Boolean);
  if (dec.length >= 1 && dec.every((t) => /^\d{1,3}$/.test(t) && Number(t) <= 255)) {
    return { buf: Buffer.from(dec.map(Number)), format: '十进制列表' };
  }

  throw new Error('未能从输入中识别任何字节字面量。支持：\\xNN 转义串、0xNN 数组、NNh（IDA）、纯 hex 串、十进制列表。');
}

/* ---------------- tool 1: hex_convert ---------------- */

const hexConvert = {
  name: 'hex_convert',
  description:
    'Convert between text, source-code byte literals, and hex. ' +
    'direction=text2hex: literal text -> hex bytes (choose encoding). ' +
    'direction=hex2text: hex bytes -> decoded text (reports undecodable positions). ' +
    'direction=source2bytes: extract byte literals from a source snippet (0xNN arrays, \\xNN escapes, IDA NNh, pure hex, decimal lists) and show every hex form. ' +
    'Read-only, pure computation.',
  parameters: {
    type: 'object',
    properties: {
      direction: { type: 'string', enum: ['text2hex', 'hex2text', 'source2bytes'] },
      input: { type: 'string', description: 'text / hex string / source snippet' },
      encoding: { type: 'string', enum: ENCODINGS, description: 'default utf8; gbk/big5/shift_jis/euc-kr for CJK text' },
      style: { type: 'string', enum: ['spaced', 'compact', 'csharp', 'js', 'ida', 'csv'], description: 'hex output style, default spaced' },
    },
    required: ['direction', 'input'],
    additionalProperties: false,
  },
  output: {
    schema: { type: 'object', properties: { text: { type: 'string' } } },
    render: (args, value) => textBlock(value.text ?? JSON.stringify(value)),
  },
  isConcurrencySafe: () => true,
  async execute(args) {
    const { direction, input, encoding, style } = args;
    if (typeof input !== 'string' || input.length === 0) throw new Error('input 不能为空');
    if (direction === 'text2hex') {
      const buf = encodeText(input, encoding);
      const out = [
        `字节数: ${buf.length}（编码 ${encoding || 'utf8'}）`,
        `hex(${style || 'spaced'}): ${styleBytes(buf, style)}`,
        `ASCII 预览: ${asciiOf(buf.subarray(0, 200))}`,
        '',
        hexdumpLines(buf.subarray(0, 512), 0, 16),
      ];
      if (buf.length > 512) out.push(`…（hexdump 截断，共 ${buf.length} 字节）`);
      return { text: out.join('\n') };
    }
    if (direction === 'hex2text') {
      const bytes = parseHexPattern(input);
      if (bytes.some((b) => b < 0)) throw new Error('hex2text 不接受 ?? 通配符');
      const buf = Buffer.from(bytes);
      const text = decodeBytes(buf, encoding);
      const bad = [...text].filter((c) => c === '\uFFFD').length;
      const out = [
        `字节数: ${buf.length}（解码 ${encoding || 'utf8'}）`,
        `文本: ${text.length > 4000 ? text.slice(0, 4000) + '…（截断）' : text}`,
        `ASCII 预览: ${asciiOf(buf.subarray(0, 200))}`,
      ];
      if (bad > 0) out.push(`注意: 有 ${bad} 个字符无法按该编码解码（显示为 \uFFFD），可换 encoding=gbk/latin1 再试`);
      out.push('', hexdumpLines(buf.subarray(0, 512), 0, 16));
      if (buf.length > 512) out.push(`…（hexdump 截断，共 ${buf.length} 字节）`);
      return { text: out.join('\n') };
    }
    if (direction === 'source2bytes') {
      const { buf, format } = extractBytesFromSource(input);
      const out = [
        `识别方式: ${format}`,
        `字节数: ${buf.length}`,
        `spaced : ${styleBytes(buf, 'spaced')}`,
        `compact: ${styleBytes(buf, 'compact')}`,
        `csharp : ${styleBytes(buf, 'csharp')}`,
        `js     : ${styleBytes(buf, 'js')}`,
        `ida    : ${styleBytes(buf, 'ida')}`,
        `ASCII  : ${asciiOf(buf.subarray(0, 200))}`,
        '',
        hexdumpLines(buf.subarray(0, 512), 0, 16),
      ];
      if (buf.length > 512) out.push(`…（hexdump 截断，共 ${buf.length} 字节）`);
      return { text: out.join('\n') };
    }
    throw new Error(`未知 direction: ${direction}`);
  },
};

/* ---------------- tool 2: pattern_scan ---------------- */

function scanBytes(buf, bytes) {
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] < 0) { curStart = -1; curLen = 0; continue; }
    if (curStart < 0) { curStart = i; curLen = 1; } else curLen++;
    if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
  }
  if (bestLen === 0) throw new Error('pattern 不能全是通配符');
  const anchor = Buffer.from(bytes.slice(bestStart, bestStart + bestLen));
  const matches = [];
  let pos = buf.indexOf(anchor);
  while (pos !== -1) {
    const start = pos - bestStart;
    if (start >= 0 && start + bytes.length <= buf.length) {
      let ok = true;
      for (let i = 0; i < bytes.length; i++) {
        if (bytes[i] >= 0 && buf[start + i] !== bytes[i]) { ok = false; break; }
      }
      if (ok) matches.push(start);
    }
    pos = buf.indexOf(anchor, pos + 1);
  }
  return matches;
}

const patternScan = {
  name: 'pattern_scan',
  description:
    'Search a binary file for a byte pattern and report offsets with surrounding hex context. ' +
    'mode=hex: IDA-style pattern with ?? wildcards, e.g. "38 84 0C ?? ?? 75 0E" (also accepts 0xNN/NNh/comma forms). ' +
    'mode=text: search for an encoded string (default utf8, supports gbk etc.). Read-only.',
  parameters: {
    type: 'object',
    properties: {
      path: { type: 'string', description: 'absolute file path' },
      pattern: { type: 'string', description: 'hex pattern (mode=hex) or plain text (mode=text)' },
      mode: { type: 'string', enum: ['hex', 'text'], description: 'default hex' },
      encoding: { type: 'string', enum: ENCODINGS, description: 'text mode encoding, default utf8' },
      max_matches: { type: 'integer', description: 'default 100, max 1000' },
      context_bytes: { type: 'integer', description: 'hex context window before/after each match, default 16, max 64' },
    },
    required: ['path', 'pattern'],
    additionalProperties: false,
  },
  output: {
    schema: { type: 'object', properties: { text: { type: 'string' } } },
    render: (args, value) => textBlock(value.text ?? JSON.stringify(value)),
  },
  isConcurrencySafe: () => true,
  async execute(args) {
    const { path: fp, pattern, mode, encoding, max_matches, context_bytes } = args;
    if (!fp || !pattern) throw new Error('path 和 pattern 必填');
    const limit = Math.min(Math.max(1, max_matches || 100), 1000);
    const ctxN = Math.min(Math.max(0, context_bytes || 16), 64);
    const stat = await fs.stat(fp);
    if (!stat.isFile()) throw new Error('目标不是文件');
    if (stat.size > MAX_FILE) throw new Error(`文件超过 ${MAX_FILE / 1024 / 1024}MB 上限`);
    const buf = await fs.readFile(fp);
    const bytes = mode === 'text' ? Array.from(encodeText(pattern, encoding)) : parseHexPattern(pattern);
    const all = scanBytes(buf, bytes);
    const out = [
      `文件: ${fp}（${buf.length} 字节）`,
      `pattern: ${bytes.map((b) => (b < 0 ? '??' : b.toString(16).toUpperCase().padStart(2, '0'))).join(' ')}`,
      `匹配: ${all.length} 处${all.length > limit ? `（只显示前 ${limit} 处）` : ''}`,
      '',
    ];
    for (const off of all.slice(0, limit)) {
      const s = Math.max(0, off - ctxN);
      const e = Math.min(buf.length, off + bytes.length + ctxN);
      out.push(`@ 0x${off.toString(16).toUpperCase().padStart(8, '0')} (十进制 ${off})`);
      out.push(hexdumpLines(buf.subarray(s, e), s, 16));
      out.push('');
    }
    return { text: out.join('\n') };
  },
};

/* ---------------- tool 3: hexdump ---------------- */

const hexdump = {
  name: 'hexdump',
  description: 'Read a region of a file and return a canonical hex+ASCII dump (offset | 16 hex bytes | ASCII). Read-only.',
  parameters: {
    type: 'object',
    properties: {
      path: { type: 'string', description: 'absolute file path' },
      offset: { type: 'integer', description: 'start offset, default 0; accepts decimal' },
      length: { type: 'integer', description: 'bytes to dump, default 256, max 4096' },
    },
    required: ['path'],
    additionalProperties: false,
  },
  output: {
    schema: { type: 'object', properties: { text: { type: 'string' } } },
    render: (args, value) => textBlock(value.text ?? JSON.stringify(value)),
  },
  isConcurrencySafe: () => true,
  async execute(args) {
    const { path: fp } = args;
    if (!fp) throw new Error('path 必填');
    const len = Math.min(Math.max(1, args.length || 256), 4096);
    const off = Math.max(0, args.offset || 0);
    const fh = await fs.open(fp, 'r');
    try {
      const size = (await fh.stat()).size;
      if (off >= size) throw new Error(`offset ${off} 超出文件大小 ${size}`);
      const n = Math.min(len, size - off);
      const buf = Buffer.alloc(n);
      await fh.read(buf, 0, n, off);
      return { text: `${fp}  总大小 ${size} 字节  区域 [${off}, ${off + n})\n\n${hexdumpLines(buf, off, 16)}` };
    } finally {
      await fh.close();
    }
  },
};

/* ---------------- tool 4: ipv6_parse ---------------- */

function compressIPv6(groups) {
  // RFC 5952: longest run of >=2 zero groups, leftmost wins, lowercase
  let bestI = -1, bestLen = 0, i = 0;
  while (i < 8) {
    if (groups[i] === 0) {
      let j = i;
      while (j < 8 && groups[j] === 0) j++;
      if (j - i > bestLen) { bestLen = j - i; bestI = i; }
      i = j;
    } else i++;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestLen >= 2) {
    const head = hex.slice(0, bestI).join(':');
    const tail = hex.slice(bestI + bestLen).join(':');
    return `${head}::${tail}`;
  }
  return hex.join(':');
}

const MULTICAST_SCOPE = {
  0: '保留', 1: '接口本地 (interface-local)', 2: '链路本地 (link-local)',
  3: '管理域本地 (admin-local)', 5: '站点本地 (site-local)', 8: '组织本地 (organization-local)',
  14: '全局 (global)', 15: '保留 (reserved)',
};

function classifyIPv6(g) {
  const tags = [];
  if (g.every((x) => x === 0)) tags.push('未指定地址 (::/128)');
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff)
    tags.push('IPv4 映射地址 (::ffff:0:0/96)', `内嵌 IPv4: ${(g[6] >> 8) & 0xff}.${g[6] & 0xff}.${(g[7] >> 8) & 0xff}.${g[7] & 0xff}`);
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1) tags.push('环回地址 (::1)');
  if ((g[0] & 0xffc0) === 0xfe80) tags.push('链路本地 (fe80::/10) — 仅本链路有效，通常需 zone id');
  if ((g[0] & 0xfe00) === 0xfc00) tags.push('唯一本地地址 ULA (fc00::/7) — 类比私网');
  if ((g[0] & 0xff00) === 0xff00) {
    const flags = (g[0] >> 4) & 0x0f;
    const scope = g[0] & 0x0f;
    tags.push(`组播 (ff00::/8)，范围: ${MULTICAST_SCOPE[scope] || `未分配(${scope})`}`);
    tags.push((flags & 1) === 0 ? '永久组播地址' : '临时组播地址');
    if (flags & 2) tags.push('前缀组播 (flag bit 1)');
    if (flags & 4) tags.push('组播基于单播前缀 (flag bit 2)');
  }
  if (g[0] === 0x2002) tags.push('6to4 (2002::/16)', `内嵌 IPv4: ${(g[1] >> 8) & 0xff}.${g[1] & 0xff}.${(g[2] >> 8) & 0xff}.${g[2] & 0xff}`);
  if (g[0] === 0x2001 && g[1] === 0x0db8) tags.push('文档前缀 (2001:db8::/32) — RFC 3849，示例专用');
  if (g[0] === 0x2001 && g[1] === 0x0000) tags.push('Teredo (2001::/32)');
  if ((g[0] === 0x0064 && (g[1] & 0xff00) === 0xff00)) tags.push('NAT64 (64:ff9b::/96 族)');
  if (tags.length === 0) tags.push('全局单播 (GUA)');
  return tags;
}

function parseIPv6(input) {
  let s = String(input).trim();
  if (!s) throw new Error('address 不能为空');
  let zone = null, prefix = null;
  const zi = s.indexOf('%');
  if (zi >= 0) { zone = s.slice(zi + 1); s = s.slice(0, zi); }
  const pi = s.indexOf('/');
  if (pi >= 0) {
    prefix = Number(s.slice(pi + 1));
    s = s.slice(0, pi);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) throw new Error('前缀长度需为 0-128');
  }
  // 32-hex-digit byte form
  if (!s.includes(':') && /^([0-9A-Fa-f]{2})+$/.test(s) && s.length === 32) s = (s.match(/.{4}/g) || []).join(':');
  let v4tail = null;
  const v4m = s.match(/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4m) {
    for (let k = 1; k <= 4; k++) if (Number(v4m[k]) > 255) throw new Error('内嵌 IPv4 段非法');
    v4tail = [((Number(v4m[1]) << 8) | Number(v4m[2])), ((Number(v4m[3]) << 8) | Number(v4m[4]))];
    let headPart = s.slice(0, v4m.index);
    // 只去掉紧邻 IPv4 的单个冒号；保留 '::'
    if (!headPart.endsWith('::') && headPart.endsWith(':')) headPart = headPart.slice(0, -1);
    s = headPart;
  }
  let head, tail = [];
  if (s.includes('::')) {
    const parts = s.split('::');
    if (parts.length !== 2) throw new Error(':: 只能出现一次');
    head = parts[0] === '' ? [] : parts[0].split(':');
    tail = parts[1] === '' ? [] : parts[1].split(':');
  } else { head = s.split(':'); }
  const parseTok = (t) => {
    if (/^[0-9A-Fa-f]{1,4}$/.test(t)) return parseInt(t, 16);
    throw new Error(`非法分组「${t}」`);
  };
  const hg = head.map(parseTok);
  const tg = tail.map(parseTok).concat(v4tail || []);
  const fixed = hg.length + tg.length;
  const groups = new Array(8);
  if (s.includes('::')) {
    if (fixed > 8) throw new Error('分组过多');
    const zeros = 8 - fixed;
    for (let i = 0; i < hg.length; i++) groups[i] = hg[i];
    for (let i = 0; i < zeros; i++) groups[hg.length + i] = 0;
    for (let i = 0; i < tg.length; i++) groups[8 - tg.length + i] = tg[i];
  } else {
    const all = hg.concat(tg);
    if (all.length !== 8) throw new Error(`需要 8 个 16 位分组，实际 ${all.length} 个`);
    for (let i = 0; i < 8; i++) groups[i] = all[i];
  }
  return { groups, zone, prefix };
}

function groupToHex(g) { return g.toString(16).padStart(4, '0'); }

function groupsToBytes(groups) {
  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) buf.writeUInt16BE(groups[i], i * 2);
  return buf;
}

function cidrInfo(groups, prefix) {
  const out = [];
  const net = groups.slice();
  for (let bit = prefix; bit < 128; bit++) {
    const wi = Math.floor(bit / 16), bi = 15 - (bit % 16);
    net[wi] &= ~(1 << bi) & 0xffff;
  }
  out.push(`网络地址: ${compressIPv6(net)}`);
  out.push(`前缀: /${prefix}（子网掩码 ${groupToHex(mask16(prefix, 0))}:${groupToHex(mask16(prefix, 1))}:${groupToHex(mask16(prefix, 2))}:${groupToHex(mask16(prefix, 3))}:${groupToHex(mask16(prefix, 4))}:${groupToHex(mask16(prefix, 5))}:${groupToHex(mask16(prefix, 6))}:${groupToHex(mask16(prefix, 7))}）`);
  const last = net.map((g, i) => (g | (~mask16(prefix, i))) & 0xffff);
  out.push(`地址范围: ${compressIPv6(net)} ～ ${compressIPv6(last)}`);
  const wc = mask16(prefix, 0);
  const wild = [];
  for (let i = 0; i < 8; i++) wild.push(groupToHex((~mask16(prefix, i)) & 0xffff));
  out.push(`反掩码(wildcard): ${wild.join(':')}`);
  const hostBits = 128 - prefix;
  out.push(`地址数量: 2^${hostBits} = ${(1n << BigInt(hostBits)).toString()}`);
  return out;
}

function mask16(prefix, word) {
  const start = word * 16;
  if (prefix >= start + 16) return 0xffff;
  if (prefix <= start) return 0x0000;
  const bits = prefix - start; // 1..15
  return (0xffff << (16 - bits)) & 0xffff;
}

const ipv6Parse = {
  name: 'ipv6_parse',
  description:
    'Fully parse an IPv6 address (or 32-hex-digit byte form): expanded and RFC 5952 compressed forms, 16-byte hex, bit groups, ' +
    'type classification (GUA/link-local/ULA/multicast+scope/loopback/IPv4-mapped/6to4/Teredo/NAT64/documentation), zone id, ' +
    'and with a /prefix the network address, mask, range, wildcard and size. Pure computation.',
  parameters: {
    type: 'object',
    properties: { address: { type: 'string', description: 'e.g. fe80::1%eth0, 2001:db8::/64, ::ffff:192.168.1.1, 2002c0a80101...' } },
    required: ['address'],
    additionalProperties: false,
  },
  output: {
    schema: { type: 'object', properties: { text: { type: 'string' } } },
    render: (args, value) => textBlock(value.text ?? JSON.stringify(value)),
  },
  isConcurrencySafe: () => true,
  async execute(args) {
    const { groups, zone, prefix } = parseIPv6(args.address);
    const buf = groupsToBytes(groups);
    const out = [
      `输入: ${args.address}`,
      `展开: ${groups.map((g) => groupToHex(g).toUpperCase()).join(':')}`,
      `压缩(RFC5952): ${compressIPv6(groups)}${zone ? `%${zone}` : ''}`,
      `字节: ${bytesToHexSpaced(buf)}`,
      `分组: ${groups.map((g) => `0x${groupToHex(g).toUpperCase()}(${g})`).join(' ')}`,
      `类型: ${classifyIPv6(groups).join('；')}`,
    ];
    if (zone) out.push(`zone id: ${zone}（链路本地/站点本地地址需绑定接口）`);
    if (prefix !== null) {
      out.push('');
      out.push(...cidrInfo(groups, prefix));
    }
    return { text: out.join('\n') };
  },
};

/* ---------------- registration ---------------- */

const TOOL_LIST = [hexConvert, patternScan, hexdump, ipv6Parse];

export function apply(ctx) {
  ctx.effect(() => {
    const offs = [];
    for (const tool of TOOL_LIST) offs.push(ctx.tools.register(tool));
    return () => offs.forEach((f) => f());
  }, 'dsh-hexparse: tools');
  // The sidebar page runs the very same tool implementations over an owner-only fetch route.
  ctx.effect(() => ctx.connection.fetch.register({
    path: '/api/hexparse/execute',
    methods: ['POST'],
    requestBody: 'buffered',
    fetch: async (request) => {
      let body;
      try { body = await request.json(); } catch { return jsonResponse(400, { error: 'invalid-json' }); }
      const tool = TOOL_LIST.find((t) => t.name === body?.tool);
      if (!tool) return jsonResponse(400, { error: 'unknown-tool' });
      try {
        const result = await tool.execute(body.args ?? {}, {});
        return jsonResponse(200, result);
      } catch (error) {
        return jsonResponse(200, { error: error instanceof Error ? error.message : String(error) });
      }
    },
  }), 'dsh-hexparse: page route');
}

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}
