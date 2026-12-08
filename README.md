# vazou

Encontra chaves secretas vazadas no build do seu frontend, antes do deploy.

*English summary at the [end of this file](#english).*

Todo texto que vai para a pasta `dist/` (ou `.next/`, `build/`) é público. Variáveis com prefixo `VITE_`, `NEXT_PUBLIC_` ou `REACT_APP_` são copiadas para o JavaScript do navegador. Se você colocar uma chave do Gemini, da OpenAI ou a `service_role` do Supabase numa dessas variáveis, qualquer pessoa lê a chave pelo DevTools.

O `vazou` lê o **resultado do build** (não o repositório), procura chaves conhecidas e diz como corrigir cada uma, em português.

## Uso

Não precisa instalar nada. Rode na raiz do projeto, depois do build:

```bash
npm run build
npx github:bernardomanzoni/vazou ./dist
```

Exemplo de saída:

```
Escaneando ./dist

✗ ALTA  Chave de API do Google (Gemini, Maps, etc.)
  assets/index-3f2a.js:1:58
  AIza…xx
  Como corrigir: Se a chave é do Gemini, ela vazou: revogue e mova a chamada para um backend. ...

1 problema(s) em 3 arquivos.
```

Códigos de saída:

| Código | Significado |
|---|---|
| `0` | Pasta limpa |
| `1` | Achou vazamento (severidade igual ou maior que `--fail-on`) |
| `2` | Erro de uso, ou o scan ficou incompleto (arquivo ilegível ou maior que 100 MB) |

Por isso ele serve como etapa de CI. Um scan incompleto nunca é tratado como "limpo".

Requisito: Node 18 ou mais novo. O projeto não tem dependências.

## O que ele detecta

| Regra (`id`) | O que procura |
|---|---|
| `google-api-key` | Chave do Google (Gemini, Maps) |
| `openai-key`, `anthropic-key`, `openrouter-key`, `groq-key` | Chaves de LLM |
| `supabase-service-role` | JWT com `role: service_role` (a `anon` não gera alerta) |
| `supabase-secret-key` | Chave `sb_secret_...` |
| `stripe-secret-key` | `sk_live_...` e `rk_live_...` |
| `mercadopago-token` | Access token (a public key não gera alerta) |
| `asaas-key` | Chave de API do Asaas |
| `sendgrid-key`, `resend-key` | Chaves de e-mail |
| `github-token`, `slack-token`, `aws-access-key` | Tokens de infraestrutura |
| `private-key` | Chave privada PEM |
| `database-url` | URL `postgres://usuario:senha@host`, MySQL, MongoDB, Redis |
| `env-file` | Arquivo `.env` dentro da pasta publicada |
| `source-map` | Source map público com `sourcesContent` (severidade média) |

Veja a lista completa com `npx github:bernardomanzoni/vazou --list-rules`.

## Opções

```
vazou <pasta> [opções]

--fail-on <nível>   falha (código 1) a partir deste nível: high (padrão) ou medium
--ignore <regra>    ignora uma regra pelo id (pode repetir)
--json              saída em JSON (o valor da chave sempre aparece mascarado)
--lang <pt|en>      idioma da saída (padrão: pt)
--list-rules        lista as regras
```

O valor da chave nunca é impresso por completo. Só aparecem os 4 primeiros e os 2 últimos caracteres.

## Usar no CI (GitHub Actions)

```yaml
- run: npm ci
- run: npm run build
- run: npx github:bernardomanzoni/vazou ./dist
```

Se o build falhar aqui, o deploy não acontece.

## Se o vazou achar uma chave

1. **Revogue a chave agora.** Ela já esteve pública. Remover do código não a protege.
2. Mova a chamada que usa a chave para um backend (API route, função serverless, edge function).
3. Guarde a chave em variável de ambiente **sem** prefixo público.
4. Faça o build de novo e rode o `vazou` outra vez.

## Limitações

- O `vazou` usa padrões conhecidos. Ele **não** acha segredos sem formato fixo (por exemplo uma senha escolhida por você).
- Ele **não** acha uma chave dividida em pedaços (`"AIza"+"Sy..."`) nem codificada (base64).
- Ele escaneia todo arquivo de texto da pasta. Pula arquivos binários (com byte NUL nos primeiros 8000 bytes, o que inclui UTF-16), as pastas `node_modules` e `.git` e links simbólicos.
- URLs de banco com senha de exemplo (`user:password@host`, `${DB_PASS}`, `<senha>`) não geram alerta.
- Pode haver falso positivo. Um caso comum: chave do Google Maps restrita por domínio, que é feita para ser pública. Use `--ignore google-api-key`.
- Ele só avisa. Quem revoga a chave é você.
- Para escanear o repositório e o histórico do Git, use também o [gitleaks](https://github.com/gitleaks/gitleaks) ou o [trufflehog](https://github.com/trufflesecurity/trufflehog). Eles cobrem outro lugar onde chaves vazam.

## Segurança

O `vazou` lê segredos, então o código é pequeno de propósito (cerca de 400 linhas) para você poder auditar:

- **Sem rede e sem processos:** só importa `node:fs` e `node:path`. Não existe `fetch`, `http`, `child_process` nem `eval`.
- **Só leitura:** nenhuma função que escreve, apaga ou muda permissão de arquivo.
- **Zero dependências** e nenhum script que rode na instalação.
- **A chave nunca sai completa:** a saída (texto ou JSON) mostra só os 4 primeiros e os 2 últimos caracteres.
- **Pasta hostil não trava nem ataca:** toda regex tem limite de tamanho, links simbólicos não são seguidos e caracteres de controle em nomes de arquivo não chegam ao terminal.

Para reportar uma vulnerabilidade, veja [SECURITY.md](SECURITY.md).

## Contribuir

Contribuições são bem-vindas, principalmente **novas regras** (provedores brasileiros e de IA).

1. Faça um fork e rode `npm test`.
2. Adicione a regra em `src/rules.js` (`id`, `name`, `severity`, `pattern`, `fix`).
3. Adicione um teste em `test/scan.test.js`. Monte a chave falsa em partes, como os outros testes fazem, para o repositório não conter texto parecido com um segredo.
4. Abra um pull request.

## Licença

MIT. Veja [LICENSE](LICENSE).

---

## English

`vazou` ("it leaked", in Portuguese) scans your frontend **build output** (`dist/`, `.next/`, `build/`) for leaked secret keys before you deploy. Env vars prefixed with `VITE_`, `NEXT_PUBLIC_` or `REACT_APP_` are bundled into public JavaScript, so a Gemini, OpenAI or Supabase `service_role` key placed there is readable by anyone.

```bash
npm run build
npx github:bernardomanzoni/vazou ./dist --lang en
```

- Zero dependencies, Node 18+.
- Exit code `1` on a leak, so it works as a CI step.
- Detects LLM keys, Supabase `service_role`, Stripe live keys, AWS/GitHub/Slack tokens, private keys, database URLs with passwords, `.env` files and public source maps. It also covers Brazilian providers (Mercado Pago, Asaas).
- Keys are always printed masked.
- Heuristic: it finds known key formats only. If it finds a key, revoke it first, then move the call to a backend.

Contributions with new rules are welcome. MIT license.
