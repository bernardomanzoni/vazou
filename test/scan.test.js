import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanDir } from '../src/scan.js';
import { run } from '../src/cli.js';

// Chaves FALSAS montadas em tempo de execução, para o próprio repositório
// não conter nenhum texto que pareça um segredo.
const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (role) => `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ role, iss: 'supabase' })}.${'s'.repeat(30)}`;
const fake = {
  google: 'AI' + 'za' + 'x'.repeat(35),
  openai: 'sk-' + 'proj-' + 'a'.repeat(40),
  anthropic: 'sk-' + 'ant-' + 'api03-' + 'b'.repeat(40),
  stripe: 'sk_' + 'live_' + 'c'.repeat(26),
  aws: 'AK' + 'IA' + 'D'.repeat(16),
  github: 'gh' + 'p_' + 'e'.repeat(36),
  mpToken: 'APP_' + 'USR-' + '1'.repeat(16) + '-010101-' + 'f'.repeat(32) + '-123456789',
  mpPublic: 'APP_' + 'USR-' + '12345678-1234-1234-1234-123456789012',
  dbUrl: 'post' + 'gres://admin:hunter2pass@db.example.com:5432/app',
};

function project(files) {
  const dir = mkdtempSync(join(tmpdir(), 'vazou-'));
  for (const [name, content] of Object.entries(files)) {
    const path = join(dir, name);
    mkdirSync(join(path, '..'), { recursive: true });
    writeFileSync(path, content);
  }
  return dir;
}

const ids = (dir, opts) => scanDir(dir, opts).findings.map((f) => f.id).sort();

test('detecta chaves de provedores comuns', () => {
  const dir = project({ 'assets/index.js': Object.values(fake).filter((v) => v !== fake.mpPublic).map((v) => `var k="${v}";`).join('\n') });
  assert.deepEqual(ids(dir), [
    'anthropic-key', 'aws-access-key', 'database-url', 'github-token',
    'google-api-key', 'mercadopago-token', 'openai-key', 'stripe-secret-key',
  ]);
  rmSync(dir, { recursive: true });
});

test('service_role do Supabase é detectada, anon não', () => {
  const dir = project({ 'a.js': `var a="${jwt('anon')}";`, 'b.js': `var b="${jwt('service_role')}";` });
  const found = scanDir(dir).findings;
  assert.equal(found.length, 1);
  assert.equal(found[0].id, 'supabase-service-role');
  assert.equal(found[0].file, 'b.js');
  rmSync(dir, { recursive: true });
});

test('public key do Mercado Pago não gera alerta', () => {
  const dir = project({ 'a.js': `var p="${fake.mpPublic}";` });
  assert.deepEqual(ids(dir), []);
  rmSync(dir, { recursive: true });
});

test('linha e coluna apontam para o início do segredo', () => {
  const dir = project({ 'a.js': `// linha 1\nvar x = 1; var k="${fake.google}";` });
  const [f] = scanDir(dir).findings;
  assert.equal(f.line, 2);
  assert.equal(f.col, 'var x = 1; var k="'.length + 1);
  rmSync(dir, { recursive: true });
});

test('o valor aparece mascarado e ocorrências repetidas são agrupadas', () => {
  const dir = project({ 'a.js': `a="${fake.google}";b="${fake.google}";` });
  const { findings } = scanDir(dir);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].count, 2);
  assert.ok(!findings[0].sample.includes('xxxxxxxx'));
  rmSync(dir, { recursive: true });
});

test('--ignore desliga uma regra', () => {
  const dir = project({ 'a.js': `a="${fake.google}";` });
  assert.deepEqual(ids(dir, { ignore: new Set(['google-api-key']) }), []);
  rmSync(dir, { recursive: true });
});

test('arquivo .env no build e source map com código-fonte', () => {
  const dir = project({
    '.env': 'FOO=bar',
    '.env.example': 'FOO=',
    'app.js.map': '{"version":3,"sourcesContent":["x"]}',
  });
  assert.deepEqual(ids(dir), ['env-file', 'source-map']);
  rmSync(dir, { recursive: true });
});

test('ignora node_modules e arquivos binários', () => {
  const dir = project({ 'node_modules/x/a.js': `a="${fake.google}";`, 'logo.png': `\u0000\u0001${fake.google}` });
  assert.deepEqual(ids(dir), []);
  rmSync(dir, { recursive: true });
});

test('CLI: código de saída 1 com vazamento, 0 sem, 2 em uso errado', () => {
  const bad = project({ 'a.js': `a="${fake.openai}";` });
  const clean = project({ 'a.js': 'console.log("oi")' });
  const quiet = () => {};
  assert.equal(run([bad], quiet, quiet), 1);
  assert.equal(run([clean], quiet, quiet), 0);
  assert.equal(run(['/pasta/que/nao/existe'], quiet, quiet), 2);
  assert.equal(run([bad, '--fail-on', 'xyz'], quiet, quiet), 2);
  rmSync(bad, { recursive: true });
  rmSync(clean, { recursive: true });
});

test('CLI: --fail-on high não falha por source map (medium)', () => {
  const dir = project({ 'a.js.map': '{"sourcesContent":["x"]}' });
  const quiet = () => {};
  assert.equal(run([dir], quiet, quiet), 0);
  assert.equal(run([dir, '--fail-on', 'medium'], quiet, quiet), 1);
  rmSync(dir, { recursive: true });
});

test('CLI: --json nunca imprime o segredo completo', () => {
  const dir = project({ 'a.js': `a="${fake.stripe}";` });
  let printed = '';
  run([dir, '--json'], (s) => (printed += s), () => {});
  assert.ok(!printed.includes(fake.stripe));
  assert.equal(JSON.parse(printed).findings[0].rule, 'stripe-secret-key');
  rmSync(dir, { recursive: true });
});

test('chave do Google terminando em hífen é detectada', () => {
  const dir = project({ 'a.js': `a="${'AI' + 'za' + 'x'.repeat(34)}-";` });
  assert.deepEqual(ids(dir), ['google-api-key']);
  rmSync(dir, { recursive: true });
});

test('entrada hostil não causa ReDoS', () => {
  const dir = project({ 'a.js': 'eyJ'.repeat(1_000_000), 'b.js': 'postgres://a:'.repeat(300_000) });
  const t0 = Date.now();
  scanDir(dir);
  assert.ok(Date.now() - t0 < 5000);
  rmSync(dir, { recursive: true });
});

test('--fail-on com nome herdado de Object é rejeitado (código 2)', () => {
  const dir = project({ 'a.js': `a="${fake.google}";` });
  assert.equal(run([dir, '--fail-on', 'constructor'], () => {}, () => {}), 2);
  rmSync(dir, { recursive: true });
});

test('URL de banco com senha de exemplo não gera alerta', () => {
  const dir = project({ 'a.md': 'use post' + 'gres://user:password@localhost:5432/db ou mysql://root:${DB_PASS}@db' });
  assert.deepEqual(ids(dir), []);
  rmSync(dir, { recursive: true });
});
