// Browser-safe, dependency-free Burp XML to HAR 1.2 conversion.
// Processing is streamed from the selected local File; no network requests are made.
export const MAX_PART_BYTES = 16 * 1024 * 1024;
export const MAX_PART_ENTRIES = 500;
const MAX_ITEM_CHARS = 96 * 1024 * 1024;
export const HAR_PREFIX = '{"log":{"version":"1.2","creator":{"name":"Burp XML to ARTEX HAR","version":"1"},"entries":[';
export const HAR_SUFFIX = ']}}';
const encoder = new TextEncoder();
const headerDecoder = new TextDecoder('iso-8859-1');

export function field(item, name) {
  const match = new RegExp(`<${name}\\b([^>]*)>([\\s\\S]*?)<\\/${name}>`, 'i').exec(item);
  if (!match) return null;
  const cdata = /^<!\[CDATA\[([\s\S]*)\]\]>$/.exec(match[2].trim());
  return { attrs: match[1], text: cdata ? cdata[1] : xmlDecode(match[2]) };
}

function xmlDecode(value) {
  return value.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (_, entity) => {
    if (entity[0] === '#') {
      const n = entity[1].toLowerCase() === 'x' ? parseInt(entity.slice(2), 16) : parseInt(entity.slice(1), 10);
      return n <= 0x10ffff ? String.fromCodePoint(n) : '';
    }
    return { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }[entity.toLowerCase()];
  });
}

export async function scanItems(file, onItem, onProgress = () => {}) {
  const reader = file.stream().getReader();
  const decoder = new TextDecoder();
  let buffer = '', bytesRead = 0, count = 0, found = false;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      bytesRead += value.byteLength;
      buffer += decoder.decode(value, { stream: true });
      while (true) {
        const start = /<item(?:\s[^>]*)?>/i.exec(buffer);
        if (!start) { buffer = buffer.slice(-32); break; }
        found = true;
        if (start.index) buffer = buffer.slice(start.index);
        const end = buffer.indexOf('</item>');
        if (end < 0) {
          if (buffer.length > MAX_ITEM_CHARS) throw new Error('One XML item exceeds 96 MiB. Export a smaller selection from Burp.');
          break;
        }
        count++;
        await onItem(buffer.slice(0, end + 7), count);
        buffer = buffer.slice(end + 7);
      }
      onProgress(bytesRead, file.size, count);
    }
    buffer += decoder.decode();
    if (!found) throw new Error('No Burp <item> elements found. Select Burp’s Save items XML export.');
    if (/<item(?:\s[^>]*)?>/i.test(buffer)) throw new Error('The XML ended inside an item. The export may be incomplete.');
    onProgress(bytesRead, file.size, count);
    return count;
  } finally { reader.releaseLock(); }
}

function decodeMessage(item, name) {
  const node = field(item, name);
  if (!node) throw new Error(`Missing ${name}`);
  if (!/\bbase64\s*=\s*["']true["']/i.test(node.attrs)) throw new Error(`${name} is not base64. Export Burp items with base64 values.`);
  const encoded = node.text.replace(/\s/g, '');
  if (!encoded || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) throw new Error(`Invalid ${name} base64`);
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function encodeBase64(bytes) {
  const step = 24576; // divisible by 3, so chunks concatenate without padding gaps
  let result = '';
  for (let i = 0; i < bytes.length; i += step) {
    result += btoa(String.fromCharCode(...bytes.subarray(i, i + step)));
  }
  return result;
}

function httpParts(bytes) {
  let at = -1, delimiter = 4;
  for (let i = 0; i + 3 < bytes.length; i++) {
    if (bytes[i] === 13 && bytes[i + 1] === 10 && bytes[i + 2] === 13 && bytes[i + 3] === 10) { at = i; break; }
  }
  if (at < 0) {
    delimiter = 2;
    for (let i = 0; i + 1 < bytes.length; i++) if (bytes[i] === 10 && bytes[i + 1] === 10) { at = i; break; }
  }
  const head = headerDecoder.decode(bytes.subarray(0, at < 0 ? bytes.length : at));
  const body = at < 0 ? new Uint8Array() : bytes.subarray(at + delimiter);
  const [first, ...lines] = head.split(/\r?\n/);
  const headers = [];
  for (const line of lines) {
    const colon = line.indexOf(':');
    if (colon > 0) headers.push({ name: line.slice(0, colon), value: line.slice(colon + 1).trimStart() });
    else if (/^[ \t]/.test(line) && headers.length) headers.at(-1).value += ` ${line.trim()}`;
  }
  return { first, headers, body };
}

function header(headers, name) { return headers.find(h => h.name.toLowerCase() === name)?.value ?? ''; }

export function burpTime(text, offset) {
  const match = /^\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\w+)\s+(\d{4})$/.exec(text.trim());
  if (!match) throw new Error('Unsupported Burp timestamp');
  const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  const month = months.indexOf(match[1]) + 1;
  if (!month) throw new Error('Unsupported Burp month');
  const zone = ['UTC','GMT'].includes(match[4]) ? '+00:00' : offset;
  const millis = Date.parse(`${match[5]}-${String(month).padStart(2,'0')}-${match[2].padStart(2,'0')}T${match[3]}${zone}`);
  if (Number.isNaN(millis)) throw new Error('Invalid Burp timestamp');
  return new Date(millis).toISOString();
}

export function toHarEntry(item, offset) {
  const target = new URL(field(item, 'url')?.text?.trim());
  if (!['http:', 'https:'].includes(target.protocol)) throw new Error('Non-HTTP URL');
  const req = httpParts(decodeMessage(item, 'request'));
  const resp = httpParts(decodeMessage(item, 'response'));
  const method = (field(item, 'method')?.text ?? req.first.split(' ')[0]).toUpperCase();
  const status = Number(field(item, 'status')?.text ?? resp.first.split(' ')[1]);
  if (!/^[A-Z]+$/.test(method) || !Number.isInteger(status) || status < 0 || status > 999) throw new Error('Invalid method or status');
  const reqVersion = /HTTP\/\S+/.exec(req.first)?.[0] ?? 'HTTP/1.1';
  const respVersion = /HTTP\/\S+/.exec(resp.first)?.[0] ?? reqVersion;
  const reqMime = header(req.headers, 'content-type') || 'application/octet-stream';
  const respMime = header(resp.headers, 'content-type') || 'application/octet-stream';
  return {
    startedDateTime: burpTime(field(item, 'time')?.text ?? '', offset), time: 0,
    request: {
      method, url: target.toString(), httpVersion: reqVersion, cookies: [], headers: req.headers, queryString: [],
      ...(req.body.length ? { postData: { mimeType: reqMime, text: encodeBase64(req.body), encoding: 'base64' } } : {}),
      headersSize: -1, bodySize: req.body.length,
    },
    response: {
      status, statusText: resp.first.replace(/^HTTP\/\S+\s+\d+\s*/, ''), httpVersion: respVersion,
      cookies: [], headers: resp.headers,
      content: { size: resp.body.length, mimeType: respMime, text: encodeBase64(resp.body), encoding: 'base64' },
      redirectURL: header(resp.headers, 'location'), headersSize: -1, bodySize: resp.body.length,
    },
    cache: {}, timings: { send: -1, wait: -1, receive: -1 },
  };
}

export function harJson(entries) { return HAR_PREFIX + entries.join(',') + HAR_SUFFIX; }
export function utf8Bytes(text) { return encoder.encode(text).byteLength; }

export class HarPartBuilder {
  constructor(maxBytes = MAX_PART_BYTES, maxEntries = MAX_PART_ENTRIES) {
    this.maxBytes = maxBytes;
    this.maxEntries = maxEntries;
    this.entries = [];
    this.bytes = utf8Bytes(HAR_PREFIX + HAR_SUFFIX);
  }
  add(entryJson) {
    const bytes = utf8Bytes(entryJson);
    if (bytes + utf8Bytes(HAR_PREFIX + HAR_SUFFIX) > this.maxBytes) throw new Error('One exchange is too large for a HAR part');
    let completed = null;
    if (this.entries.length && (this.bytes + bytes + 1 > this.maxBytes || this.entries.length >= this.maxEntries)) completed = this.drain();
    this.entries.push(entryJson);
    this.bytes += bytes + (this.entries.length > 1 ? 1 : 0);
    return completed;
  }
  drain() {
    if (!this.entries.length) return null;
    const content = harJson(this.entries);
    const count = this.entries.length;
    this.entries = [];
    this.bytes = utf8Bytes(HAR_PREFIX + HAR_SUFFIX);
    return { content, count };
  }
}
