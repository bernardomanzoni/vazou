import { existsSync, readFileSync, statSync } from 'node:fs';
import { scanDir } from './scan.js';
import { rules, fileRules } from './rules.js';

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const RANK = { medium: 1, high: 2 };

// Nomes de arquivo e trechos vêm de uma pasta que pode ser hostil: nunca imprima
// caracteres de controle (sequências de escape) no terminal.
const safe = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');

const T = {
  pt: {
    usage: `vazou ${version}: encontra chaves secretas vazadas no seu build de frontend.

Uso:
  vazou <pasta> [opções]

Opções:
  --fail-on <nível>   falha (código 1) a partir deste nível: high (padrão) ou medium
  --ignore <regra>    ignora uma regra pelo id (pode repetir)
  --json              saída em JSON
  --lang <pt|en>      idioma da saída (padrão: pt)
  --list-rules        lista as regras
  -h, --help          mostra esta ajuda
  -v, --version       mostra a versão`,
    scanning: (dir) => `Escaneando ${dir}`,
    how: 'Como corrigir:',
    times: (n) => (n > 1 ? `  (${n} ocorrências)` : ''),
    ok: (n) => `Nenhum vazamento encontrado em ${n} arquivos.`,
    summary: (p, n) => `${p} problema(s) em ${n} arquivos.`,
    noDir: (d) => `Pasta não encontrada: ${d}`,
    badLevel: 'Valor inválido para --fail-on. Use high ou medium.',
    missing: (f) => `A opção ${f} precisa de um valor.`,
    skipped: (f, r) => `Aviso: ${f} não foi escaneado (${r === 'too-large' ? 'arquivo maior que 100 MB' : 'não foi possível ler'}). O resultado está incompleto.`,
    truncated: (f) => `Aviso: ${f} tem mais de 200 achados distintos. Só os primeiros foram listados.`,
    level: { high: 'ALTA', medium: 'MÉDIA' },
  },
  en: {
    usage: `vazou ${version}: finds leaked secret keys in your frontend build.

Usage:
  vazou <folder> [options]

Options:
  --fail-on <level>   exit with code 1 from this level: high (default) or medium
  --ignore <rule>     ignore a rule by id (repeatable)
  --json              JSON output
  --lang <pt|en>      output language (default: pt)
  --list-rules        list the rules
  -h, --help          show this help
  -v, --version       show the version`,
    scanning: (dir) => `Scanning ${dir}`,
    how: 'How to fix:',
    times: (n) => (n > 1 ? `  (${n} occurrences)` : ''),
    ok: (n) => `No leaks found in ${n} files.`,
    summary: (p, n) => `${p} issue(s) in ${n} files.`,
    noDir: (d) => `Folder not found: ${d}`,
    badLevel: 'Invalid value for --fail-on. Use high or medium.',
    missing: (f) => `The ${f} option needs a value.`,
    skipped: (f, r) => `Warning: ${f} was not scanned (${r === 'too-large' ? 'file larger than 100 MB' : 'could not be read'}). The result is incomplete.`,
    truncated: (f) => `Warning: ${f} has more than 200 distinct findings. Only the first ones are listed.`,
    level: { high: 'HIGH', medium: 'MEDIUM' },
  },
};

function parseArgs(argv) {
  const opts = { dir: undefined, failOn: 'high', ignore: new Set(), json: false, lang: 'pt' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '-v' || a === '--version') opts.version = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--list-rules') opts.listRules = true;
    else if (a === '--fail-on' || a === '--ignore' || a === '--lang') {
      const value = argv[++i];
      if (value === undefined) opts.missing = a;
      else if (a === '--fail-on') opts.failOn = value;
      else if (a === '--ignore') opts.ignore.add(value);
      else opts.lang = value;
    }
    else if (!a.startsWith('-') && !opts.dir) opts.dir = a;
    else opts.unknown = a;
  }
  return opts;
}

export function run(argv, out = console.log, err = console.error) {
  const opts = parseArgs(argv);
  const lang = Object.hasOwn(T, opts.lang) ? opts.lang : 'pt';
  const t = T[lang];
  const color = process.stdout.isTTY && !process.env.NO_COLOR;
  const paint = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);

  if (opts.version) return out(version), 0;
  if (opts.help || (!opts.dir && !opts.listRules)) return out(t.usage), opts.help ? 0 : 2;
  if (opts.unknown) return err(`${safe(opts.unknown)}?`), err(t.usage), 2;
  if (opts.missing) return err(t.missing(opts.missing)), 2;
  if (!Object.hasOwn(RANK, opts.failOn)) return err(t.badLevel), 2;

  if (opts.listRules) {
    for (const r of [...rules, ...Object.values(fileRules)]) out(`${r.id.padEnd(24)} ${r.severity.padEnd(7)} ${r.name[lang]}`);
    return 0;
  }

  if (!existsSync(opts.dir) || !statSync(opts.dir).isDirectory()) return err(t.noDir(safe(opts.dir))), 2;

  const { findings, filesScanned, skipped, truncated } = scanDir(opts.dir, { ignore: opts.ignore });
  const failing = findings.filter((f) => RANK[f.severity] >= RANK[opts.failOn]);
  // Scan incompleto nunca vira "limpo": sem vazamento confirmado, o código é 2.
  const exitCode = failing.length ? 1 : skipped.length ? 2 : 0;

  if (opts.json) {
    out(JSON.stringify({
      filesScanned,
      skipped,
      truncated,
      findings: findings.map((f) => ({
        rule: f.id, severity: f.severity, file: f.file, line: f.line, column: f.col, sample: f.sample, occurrences: f.count,
      })),
    }, null, 2));
    return exitCode;
  }

  out(paint(1, t.scanning(safe(opts.dir))));
  out('');
  for (const f of findings) {
    const badge = f.severity === 'high' ? paint('1;31', `✗ ${t.level.high}`) : paint('1;33', `! ${t.level.medium}`);
    out(`${badge}  ${f.name[lang]}`);
    out(`  ${safe(f.file)}:${f.line}:${f.col}`);
    out(`  ${paint(2, safe(f.sample))}${t.times(f.count)}`);
    out(`  ${paint(1, t.how)} ${f.fix[lang]}`);
    out('');
  }

  for (const s of skipped) err(paint(33, t.skipped(safe(s.file), s.reason)));
  for (const f of truncated) err(paint(33, t.truncated(safe(f))));
  if (findings.length === 0 && skipped.length === 0) out(paint(32, `✓ ${t.ok(filesScanned)}`));
  else if (findings.length > 0) out(paint(failing.length ? 31 : 33, t.summary(findings.length, filesScanned)));
  return exitCode;
}
