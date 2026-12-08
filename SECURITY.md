# Política de segurança

## Reportar uma vulnerabilidade

Use o relato privado do GitHub: aba **Security**, depois **Report a vulnerability**. Não abra uma issue pública para falhas de segurança.

Exemplos do que reportar:

- uma entrada (pasta ou arquivo) que trava a ferramenta ou faz ela consumir muita memória ou tempo;
- uma forma de a ferramenta imprimir uma chave completa;
- uma forma de a ferramenta ler arquivos fora da pasta escaneada, escrever em disco ou usar a rede.

## O que não é vulnerabilidade

- Uma chave que o `vazou` não detecta. Abra uma issue normal pedindo uma nova regra (veja as limitações no README).
- Um falso positivo. Abra uma issue normal.

## Garantias de projeto

O código não usa rede, não executa processos, não escreve em disco e não tem dependências.
