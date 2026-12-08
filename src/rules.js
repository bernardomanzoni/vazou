// Regras de detecção. Cada regra tem um id estável (usado em --ignore),
// um nome em pt/en, uma severidade e uma instrução de correção.
//
// Segurança: todo quantificador tem limite máximo e os limites de borda usam
// lookaround. Sem limite, um arquivo hostil causa ReDoS (tempo quadrático).
// Os testes em evals/security.test.js cobrem isso.

const FIX = {
  pt: 'Revogue a chave agora. Depois mova a chamada para um backend (API route, função serverless) e guarde a chave em variável de ambiente SEM prefixo público (nada de VITE_, NEXT_PUBLIC_, REACT_APP_).',
  en: 'Revoke the key now. Then move the call to a backend (API route, serverless function) and keep the key in an env var WITHOUT a public prefix (no VITE_, NEXT_PUBLIC_, REACT_APP_).',
};

const name = (pt, en) => ({ pt, en });

const PLACEHOLDER_PASSWORD = /^(?:pass(?:word)?|senha|secret|changeme|your[-_]?pass(?:word)?|x{3,}|\*{3,}|<[^>]*>|\$\{[^}]*\}|\{[^}]*\}|%s|%\([^)]*\)s)$/i;

function jwtRole(token) {
  try {
    const payload = token.split('.')[1];
    const json = Buffer.from(payload.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    return JSON.parse(json).role;
  } catch {
    return undefined;
  }
}

export const rules = [
  {
    id: 'anthropic-key',
    name: name('Chave da API da Anthropic', 'Anthropic API key'),
    severity: 'high',
    pattern: /sk-ant-[A-Za-z0-9_-]{20,300}/g,
    fix: FIX,
  },
  {
    id: 'openai-key',
    name: name('Chave da API da OpenAI', 'OpenAI API key'),
    severity: 'high',
    pattern: /sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,400}|(?<![A-Za-z0-9])sk-[A-Za-z0-9]{32,200}(?![A-Za-z0-9])/g,
    fix: FIX,
  },
  {
    id: 'openrouter-key',
    name: name('Chave da OpenRouter', 'OpenRouter API key'),
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])sk-or-v1-[a-f0-9]{64}(?![A-Za-z0-9])/g,
    fix: FIX,
  },
  {
    id: 'groq-key',
    name: name('Chave da Groq', 'Groq API key'),
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])gsk_[A-Za-z0-9]{40,100}(?![A-Za-z0-9])/g,
    fix: FIX,
  },
  {
    id: 'google-api-key',
    name: name('Chave de API do Google (Gemini, Maps, etc.)', 'Google API key (Gemini, Maps, etc.)'),
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g,
    fix: {
      pt: 'Se a chave é do Gemini, ela vazou: revogue e mova a chamada para um backend. Se é do Maps e está restrita por domínio no Google Cloud, é uso normal: ignore com --ignore google-api-key.',
      en: 'If this is a Gemini key, it leaked: revoke it and move the call to a backend. If it is a Maps key restricted by domain in Google Cloud, this is normal: use --ignore google-api-key.',
    },
  },
  {
    id: 'supabase-service-role',
    name: name('Chave service_role do Supabase', 'Supabase service_role key'),
    severity: 'high',
    pattern: /eyJ[A-Za-z0-9_-]{10,80}\.eyJ[A-Za-z0-9_-]{10,1000}\.[A-Za-z0-9_-]{10,200}/g,
    validate: (m) => jwtRole(m) === 'service_role',
    fix: {
      pt: 'A service_role ignora o RLS: quem tem a chave lê e apaga tudo. Gire o JWT secret do projeto e use essa chave só em backend. No navegador, use apenas a anon key.',
      en: 'service_role bypasses RLS: anyone with it can read and delete everything. Rotate the project JWT secret and use this key only on a backend. In the browser, use only the anon key.',
    },
  },
  {
    id: 'supabase-secret-key',
    name: name('Chave secreta do Supabase (sb_secret_)', 'Supabase secret key (sb_secret_)'),
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])sb_secret_[A-Za-z0-9_-]{20,100}/g,
    fix: FIX,
  },
  {
    id: 'stripe-secret-key',
    name: name('Chave secreta do Stripe (live)', 'Stripe live secret key'),
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])(?:sk|rk)_live_[0-9A-Za-z]{24,200}(?![0-9A-Za-z])/g,
    fix: FIX,
  },
  {
    id: 'mercadopago-token',
    name: name('Access token do Mercado Pago', 'Mercado Pago access token'),
    severity: 'high',
    // A public key tem o formato APP_USR-<uuid> e NÃO casa aqui.
    pattern: /\bAPP_USR-\d{10,20}-\d{6}-[a-f0-9]{32}-\d{3,12}\b/g,
    fix: FIX,
  },
  {
    id: 'asaas-key',
    name: name('Chave de API do Asaas', 'Asaas API key'),
    severity: 'high',
    pattern: /\$aact_[A-Za-z0-9_=-]{30,300}/g,
    fix: FIX,
  },
  {
    id: 'sendgrid-key',
    name: name('Chave da SendGrid', 'SendGrid API key'),
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g,
    fix: FIX,
  },
  {
    id: 'resend-key',
    name: name('Chave da Resend', 'Resend API key'),
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}(?![A-Za-z0-9])/g,
    fix: FIX,
  },
  {
    id: 'github-token',
    name: name('Token do GitHub', 'GitHub token'),
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36,255}(?![A-Za-z0-9])|(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{50,255}/g,
    fix: FIX,
  },
  {
    id: 'slack-token',
    name: name('Token do Slack', 'Slack token'),
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,200}/g,
    fix: FIX,
  },
  {
    id: 'aws-access-key',
    name: name('Access key da AWS', 'AWS access key ID'),
    severity: 'high',
    pattern: /(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])/g,
    fix: FIX,
  },
  {
    id: 'private-key',
    name: name('Chave privada (PEM)', 'Private key (PEM)'),
    severity: 'high',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g,
    fix: FIX,
  },
  {
    id: 'database-url',
    name: name('URL de banco com senha', 'Database URL with password'),
    severity: 'high',
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s:@'"`\\]{1,100}:[^\s@'"`\\]{1,200}@[^\s'"`\\]{1,200}/g,
    // Exemplos de documentação (user:password@host, ${DB_PASS}, <senha>) não são vazamento.
    validate: (m) => !PLACEHOLDER_PASSWORD.test(m.split('://')[1].split('@')[0].split(':').slice(1).join(':')),
    fix: FIX,
  },
];

// Regras por arquivo (não por conteúdo).
export const fileRules = {
  'env-file': {
    id: 'env-file',
    severity: 'high',
    name: name('Arquivo .env dentro do build', '.env file inside the build'),
    fix: {
      pt: 'Remova o arquivo da pasta publicada. Todo conteúdo dessa pasta é público. Trate as chaves dele como vazadas e gire todas.',
      en: 'Remove the file from the published folder. Everything in that folder is public. Treat its keys as leaked and rotate all of them.',
    },
  },
  'source-map': {
    id: 'source-map',
    severity: 'medium',
    name: name('Source map público com código-fonte', 'Public source map with source code'),
    fix: {
      pt: 'O source map expõe seu código-fonte original. Desative em produção (Vite: build.sourcemap = false) ou publique os maps só para a ferramenta de erros.',
      en: 'The source map exposes your original source code. Disable it in production (Vite: build.sourcemap = false) or upload maps only to your error tracker.',
    },
  },
};
