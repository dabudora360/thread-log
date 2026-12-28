// Thread log collector.
// Fetches tag pages from tsumanne.net, extracts thread text (no images),
// encrypts each thread and the index with a password-derived key, and
// deletes threads 7 days after they were first collected.
// Node.js standard library only.

import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = dirname(fileURLToPath(import.meta.url));
const DATA_DIR = join(ROOT, 'data');
const PBKDF2_ITERATIONS = 100000;
const RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
const PICKUP_MS = 10 * 24 * 60 * 60 * 1000;
const FETCH_TIMEOUT_MS = 30000;
const FETCH_DELAY_MS = 1000;
const USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

// ---------------------------------------------------------------------------
// HTML helpers
// ---------------------------------------------------------------------------

export function decodeEntities(text) {
  return text
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&nbsp;/gi, ' ')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&amp;/gi, '&');
}

function stripTags(html) {
  return decodeEntities(html.replace(/<[^>]*>/g, ''));
}

// Convert HTML to an array of plain-text lines, roughly one per block/cell.
export function htmlToLines(html) {
  const text = html
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|tr|td|th|li|h[1-6]|blockquote|table|form)>/gi, '\n')
    .replace(/<[^>]*>/g, '');
  return decodeEntities(text)
    .split('\n')
    .map((line) => line.replace(/[ \t　]+/g, ' ').trim())
    .filter((line) => line.length > 0);
}

export function extractTitle(html) {
  const match = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!match) return '(無題)';
  let title = stripTags(match[1]).trim();
  // Drop a trailing site-name suffix such as " - 二次元裏＠ふたば".
  title = title.replace(/\s*[-–—|]\s*[^-–—|]*＠[^-–—|]*$/, '').trim();
  return title || '(無題)';
}

// ---------------------------------------------------------------------------
// Tag page parsing
// ---------------------------------------------------------------------------

// Returns [{ id, url, threadNo, resCount, updated }]
// id is the numeric data-dir id from hrefs like data/2026/12/27/11000849/
export function parseTagPage(html, baseUrl) {
  const threads = [];
  const seen = new Set();
  const rows = html.split(/<tr[\s>]/i).slice(1);
  const chunks = rows.length > 0 ? rows : [html];

  for (const chunk of chunks) {
    const linkMatch = chunk.match(
      /href\s*=\s*["']([^"']*?data\/\d{4}\/\d{2}\/\d{2}\/(\d+)\/?[^"']*)["']/i,
    );
    if (!linkMatch) continue;
    const [, href, id] = linkMatch;
    if (seen.has(id)) continue;
    seen.add(id);

    let url;
    try {
      url = new URL(href, baseUrl).href;
    } catch {
      continue;
    }

    const threadNoMatch = chunk.match(/(\d+)\.htm/i);

    // Table cells; the last three columns are res count / files / update.
    const cells = [...chunk.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)].map((m) =>
      stripTags(m[1]).replace(/\s+/g, ' ').trim(),
    );
    let resCount = null;
    let updated = null;
    if (cells.length >= 3) {
      const res = parseInt(cells[cells.length - 3].replace(/[^\d]/g, ''), 10);
      if (Number.isFinite(res)) resCount = res;
      const upd = cells[cells.length - 1].match(
        /\d{4}\/\d{2}\/\d{2}[ ]\d{2}:\d{2}(:\d{2})?/,
      );
      if (upd) updated = upd[0];
    }
    if (!updated) {
      const upd = stripTags(chunk).match(/\d{4}\/\d{2}\/\d{2}[ ]\d{2}:\d{2}(:\d{2})?/);
      if (upd) updated = upd[0];
    }

    threads.push({
      id,
      url,
      threadNo: threadNoMatch ? threadNoMatch[1] : null,
      resCount,
      updated,
    });
  }
  return threads;
}

// ---------------------------------------------------------------------------
// Thread page parsing
// ---------------------------------------------------------------------------

const DATE_RE = /\d{2,4}\/\d{2}\/\d{2}(?:\([^)]*\))?\s*\d{2}:\d{2}(?::\d{2})?/;
const NO_RE = /No\.(\d+)/;

// If a post header starts at lines[i], return { no, date, consumed }.
function matchHeader(lines, i) {
  const line = lines[i];
  const noMatch = line.match(NO_RE);
  const dateMatch = line.match(DATE_RE);

  // Single line containing both date and No.
  if (noMatch && dateMatch) {
    return { no: noMatch[1], date: dateMatch[0].trim(), consumed: 1 };
  }
  // Index line, then a date+No line.
  if (/^\d{1,4}$/.test(line) && lines[i + 1]) {
    const next = matchHeader(lines, i + 1);
    if (next) return { ...next, consumed: next.consumed + 1 };
  }
  // Date line, then a No. line.
  if (dateMatch && lines[i + 1]) {
    const nextNo = lines[i + 1].match(/^No\.(\d+)\s*$/);
    if (nextNo) return { no: nextNo[1], date: dateMatch[0].trim(), consumed: 2 };
  }
  // Bare No. line (date unknown).
  if (/^No\.\d+\s*$/.test(line)) {
    return { no: noMatch[1], date: '', consumed: 1 };
  }
  return null;
}

const DROP_LINE_RE =
  /^(画像ファイル名[:：].*|そうだねx\d+|サムネイル表示中.*|返信|削除|カタログ|リロード|書き込み|投稿フォーム)$/;

// Returns { title, posts: [{ no, date, body }] } — text only, no image refs.
export function parseThreadPage(html) {
  const title = extractTitle(html);
  const bodyMatch = html.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
  const lines = htmlToLines(bodyMatch ? bodyMatch[1] : html);

  const posts = [];
  let current = null;
  for (let i = 0; i < lines.length; i++) {
    const header = matchHeader(lines, i);
    if (header) {
      current = { no: header.no, date: header.date, bodyLines: [] };
      posts.push(current);
      i += header.consumed - 1;
      continue;
    }
    if (!current) continue; // preamble before the OP header
    const line = lines[i];
    if (DROP_LINE_RE.test(line)) continue;
    if (/^画像ファイル名/.test(line)) continue;
    current.bodyLines.push(line);
  }

  return {
    title,
    posts: posts.map((p) => ({
      no: p.no,
      date: p.date,
      body: p.bodyLines.join('\n').trim(),
    })),
  };
}

// ---------------------------------------------------------------------------
// Encryption (AES-256-GCM, key via PBKDF2-SHA256)
// Ciphertext layout is ct || authTag, matching WebCrypto's AES-GCM output.
// ---------------------------------------------------------------------------

export function deriveKeyBytes(password, saltB64) {
  return pbkdf2Sync(
    password,
    Buffer.from(saltB64, 'base64'),
    PBKDF2_ITERATIONS,
    32,
    'sha256',
  );
}

export function encryptJson(value, password, saltB64) {
  const key = deriveKeyBytes(password, saltB64);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(value), 'utf8');
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const data = Buffer.concat([ct, cipher.getAuthTag()]);
  return { v: 1, iv: iv.toString('base64'), data: data.toString('base64') };
}

export function decryptJson(envelope, password, saltB64) {
  const key = deriveKeyBytes(password, saltB64);
  const raw = Buffer.from(envelope.data, 'base64');
  const tag = raw.subarray(raw.length - 16);
  const ct = raw.subarray(0, raw.length - 16);
  const decipher = createDecipheriv(
    'aes-256-gcm',
    key,
    Buffer.from(envelope.iv, 'base64'),
  );
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
  return JSON.parse(plaintext.toString('utf8'));
}

// ---------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------

export function isExpired(entry, nowMs) {
  const collected = Date.parse(entry.collectedAt);
  return Number.isFinite(collected) && nowMs - collected > RETENTION_MS;
}

export function pruneEntries(entries, nowMs) {
  const kept = [];
  const removed = [];
  for (const entry of entries) {
    (isExpired(entry, nowMs) ? removed : kept).push(entry);
  }
  return { kept, removed };
}

// ---------------------------------------------------------------------------
// Fetching
// ---------------------------------------------------------------------------

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function decodeHtml(buffer, contentType) {
  let label = 'utf-8';
  const ctMatch = (contentType || '').match(/charset=([\w-]+)/i);
  if (ctMatch) label = ctMatch[1];
  else {
    const head = Buffer.from(buffer.slice(0, 2048)).toString('latin1');
    const metaMatch = head.match(/charset=["']?([\w-]+)/i);
    if (metaMatch) label = metaMatch[1];
  }
  try {
    return new TextDecoder(label).decode(buffer);
  } catch {
    return new TextDecoder('utf-8').decode(buffer);
  }
}

async function fetchHtml(url) {
  const res = await fetch(url, {
    headers: {
      'User-Agent': USER_AGENT,
      Accept:
        'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'ja,en-US;q=0.8,en;q=0.6',
    },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    redirect: 'follow',
  });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    const snippet = body
      .replace(/<[^>]*>/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 160);
    throw new Error(`HTTP ${res.status} for ${url} :: ${snippet}`);
  }
  const buffer = await res.arrayBuffer();
  return decodeHtml(buffer, res.headers.get('content-type'));
}

function parseUpdated(value) {
  if (!value) return NaN;
  const m = value.match(/(\d{4})\/(\d{2})\/(\d{2})[ ](\d{2}):(\d{2})(?::(\d{2}))?/);
  if (!m) return Date.parse(value);
  return new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)).getTime();
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main() {
  const password = process.env.FUTABA_PASSWORD;
  if (!password) {
    console.error(
      'ERROR: FUTABA_PASSWORD is not set. ' +
        'Add it as a repository secret (Settings > Secrets and variables > Actions). ' +
        'Nothing was changed.',
    );
    process.exit(1);
  }

  const tags = JSON.parse(readFileSync(join(ROOT, 'tags.json'), 'utf8'));
  mkdirSync(DATA_DIR, { recursive: true });

  // Salt: reuse the stored one so existing ciphertext stays readable.
  const metaPath = join(DATA_DIR, 'meta.json');
  let meta;
  if (existsSync(metaPath)) {
    meta = JSON.parse(readFileSync(metaPath, 'utf8'));
  } else {
    meta = { v: 1, salt: randomBytes(16).toString('base64') };
  }
  const salt = meta.salt;

  // Existing index (decrypted). A wrong/changed password must not clobber data.
  const indexPath = join(DATA_DIR, 'index.json');
  let entries = [];
  if (existsSync(indexPath)) {
    try {
      entries = decryptJson(JSON.parse(readFileSync(indexPath, 'utf8')), password, salt);
    } catch {
      console.error(
        'ERROR: could not decrypt the existing index. ' +
          'FUTABA_PASSWORD does not match the password used for the stored data. ' +
          'Nothing was changed.',
      );
      process.exit(1);
    }
  }
  const byId = new Map(entries.map((e) => [e.id, e]));
  let dirty = !existsSync(metaPath) || !existsSync(indexPath);
  const now = new Date();
  const nowIso = now.toISOString();

  for (const { board, tag } of tags) {
    const tagUrl = `https://tsumanne.net/${board}/${encodeURIComponent(tag)}`;
    let listing;
    try {
      const html = await fetchHtml(tagUrl);
      listing = parseTagPage(html, tagUrl);
    } catch (err) {
      // One bad tag (404, renamed, network) must not fail the whole run.
      console.warn(`WARN: tag "${tag}" (${board}) skipped: ${err.message}`);
      continue;
    }
    if (listing.length === 0) {
      console.warn(`WARN: tag "${tag}" (${board}) has no threads; skipping.`);
      continue;
    }
    console.log(`Tag "${tag}": ${listing.length} threads listed.`);

    for (const item of listing) {
      const existing = byId.get(item.id);
      const listedUpdated = parseUpdated(item.updated);
      const storedUpdated = existing ? parseUpdated(existing.updated) : NaN;
      // Only pick up recently updated threads, so a run does not backfill
      // months of old threads from tag pages. Window is wider than the
      // weekly schedule + retention so nothing falls between runs.
      if (
        !existing &&
        Number.isFinite(listedUpdated) &&
        listedUpdated < now.getTime() - PICKUP_MS
      ) {
        continue;
      }
      const needsFetch =
        !existing ||
        (Number.isFinite(listedUpdated) &&
          (!Number.isFinite(storedUpdated) || listedUpdated > storedUpdated));
      if (!needsFetch) continue;

      try {
        await sleep(FETCH_DELAY_MS);
        const threadHtml = await fetchHtml(item.url);
        const { title, posts } = parseThreadPage(threadHtml);
        if (posts.length === 0) {
          console.warn(`WARN: thread ${item.id} parsed to 0 posts; skipping.`);
          continue;
        }
        const collectedAt = existing ? existing.collectedAt : nowIso;
        const updated = item.updated || existing?.updated || nowIso;
        const resCount = item.resCount ?? posts.length;
        const thread = {
          id: item.id,
          title,
          tag,
          board,
          sourceUrl: item.url,
          resCount,
          updated,
          collectedAt,
          posts,
        };
        writeFileSync(
          join(DATA_DIR, `${item.id}.json`),
          JSON.stringify(encryptJson(thread, password, salt)),
        );
        byId.set(item.id, {
          id: item.id,
          title,
          tag,
          resCount,
          updated,
          collectedAt,
        });
        dirty = true;
        console.log(`  ${existing ? 'updated' : 'collected'} ${item.id} "${title}"`);
      } catch (err) {
        console.warn(`WARN: thread ${item.id} skipped: ${err.message}`);
      }
    }
    await sleep(FETCH_DELAY_MS);
  }

  // 7-day deletion.
  const { kept, removed } = pruneEntries([...byId.values()], now.getTime());
  for (const entry of removed) {
    rmSync(join(DATA_DIR, `${entry.id}.json`), { force: true });
    console.log(`  deleted (older than 7 days) ${entry.id} "${entry.title}"`);
    dirty = true;
  }

  if (!dirty) {
    console.log('No changes.');
    return;
  }
  kept.sort((a, b) => parseUpdated(b.updated) - parseUpdated(a.updated));
  writeFileSync(metaPath, JSON.stringify(meta));
  writeFileSync(indexPath, JSON.stringify(encryptJson(kept, password, salt)));
  console.log(`Done. ${kept.length} threads stored.`);
}

const invokedDirectly =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  main().catch((err) => {
    console.error(`ERROR: ${err.stack || err.message}`);
    process.exit(1);
  });
}
