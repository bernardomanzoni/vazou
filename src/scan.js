import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, extname, join, relative } from 'node:path';
import { rules, fileRules } from './rules.js';

const SKIP_DIRS = new Set(['node_modules', '.git']);
const MAX_BYTES = 100 * 1024 * 1024;
const MAX_FINDINGS_PER_FILE = 200;
const BINARY_SNIFF_BYTES = 8000;

function isEnvFile(file) {
  const base = basename(file);
  return base.startsWith('.env') && !/\.(example|sample|template)$/.test(base);
}

// Só entradas que são arquivos ou pastas de verdade: symlinks nunca são seguidos,
// então o scanner não sai da pasta pedida e não entra em laços.
function* walk(dir) {
  const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(join(dir, entry.name));
    } else if (entry.isFile()) {
      yield join(dir, entry.name);
    }
  }
}

function lineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}

function position(starts, index) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= index) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, col: index - starts[lo] + 1 };
}

export function redact(value) {
  if (value.length <= 10) return '***';
  return `${value.slice(0, 4)}…${value.slice(-2)}`;
}

/**
 * Escaneia uma pasta e devolve os achados.
 * Escaneia todo arquivo de texto (sem byte NUL nos primeiros 8000 bytes).
 * Arquivos que não puderam ser lidos inteiros vão em `skipped`: um scan
 * incompleto nunca deve ser tratado como "limpo".
 * @param {string} root pasta a escanear (ex.: ./dist)
 * @param {{ignore?: Set<string>}} [options]
 */
export function scanDir(root, { ignore = new Set() } = {}) {
  const findings = [];
  const skipped = [];
  const truncated = [];
  let filesScanned = 0;

  for (const file of walk(root)) {
    const rel = relative(root, file) || basename(file);
    let buffer;
    try {
      if (statSync(file).size > MAX_BYTES) {
        skipped.push({ file: rel, reason: 'too-large' });
        continue;
      }
      buffer = readFileSync(file);
    } catch {
      skipped.push({ file: rel, reason: 'unreadable' });
      continue;
    }
    if (buffer.subarray(0, BINARY_SNIFF_BYTES).includes(0)) continue;

    const text = buffer.toString('utf8');
    const ext = extname(file).toLowerCase();
    filesScanned++;

    if (isEnvFile(file) && !ignore.has('env-file')) {
      findings.push({ ...fileRules['env-file'], file: rel, line: 1, col: 1, sample: basename(file), count: 1 });
    }
    if (ext === '.map' && text.includes('"sourcesContent"') && !ignore.has('source-map')) {
      findings.push({ ...fileRules['source-map'], file: rel, line: 1, col: 1, sample: basename(file), count: 1 });
    }

    const starts = lineStarts(text);
    const seen = new Map(); // valor -> achado, para juntar repetições no mesmo arquivo
    for (const rule of rules) {
      if (ignore.has(rule.id)) continue;
      for (const match of text.matchAll(rule.pattern)) {
        const value = match[0];
        if (rule.validate && !rule.validate(value)) continue;
        const previous = seen.get(value);
        if (previous) {
          previous.count++;
          continue;
        }
        if (seen.size >= MAX_FINDINGS_PER_FILE) {
          if (!truncated.includes(rel)) truncated.push(rel);
          break;
        }
        const finding = { ...rule, file: rel, ...position(starts, match.index), sample: redact(value), count: 1 };
        seen.set(value, finding);
        findings.push(finding);
      }
    }
  }

  return { findings, filesScanned, skipped, truncated };
}
