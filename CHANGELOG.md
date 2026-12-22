# Changelog

## v0.2.1 — 2026-12-22

Correções da reauditoria da v0.2.0. Formato do recibo não muda
(`spec_version` continua `0.2`).

- **Piso de preço no preço efetivo**: `min_price_cents` agora é comparado
  com `quoted_price_cents - discount_cents`; antes, desconto grande
  burlava o piso. Desconto maior que o preço cotado é recusado.
- **Alçada robusta a entrada malformada**: limite como string/float/bool
  ou negativo, e campo monetário malformado na ação, viram
  `AuthorizationError` — nunca `TypeError`.
- **`validate_structure`/`verify` nunca levantam**, inclusive com chaves
  de tipos mistos em chamada de biblioteca.
- **Ed25519**: decodificação rejeita codificação não canônica `x=0` com
  bit de sinal 1 (RFC 8032 §5.1.3).
- **Arquivo de cadeia corrompido**: `verify_chain_file` retorna o erro na
  lista em vez de levantar `JSONDecodeError`; `read_chain` levanta
  `ValueError` com o número da linha.
- **MCP**: teto de linha do stdin sem off-by-one (linha de
  `MAX_LINE_BYTES + 1` sem `\n` no EOF é recusada).
- **Documentado (README/SECURITY)**: no MCP a `authorization` é declarada
  pelo chamador — trilha de auditoria, não enforcement contra agente
  comprometido; alçada por configuração do servidor entrou no roadmap.

## v0.2.0 — 2026-12-22

Correções de auditoria de segurança antes da publicação. Quebra o formato
da v0.1 (assinatura, chaves e campo de cliente mudam), por isso minor novo
em vez de patch.

- **Ed25519 de verdade** (puro em Python, RFC 8032, vetores oficiais em
  teste): chave privada só no emissor, verificação só com a pública.
  Novo `zapproof keygen` (privada 0600, recusa sobrescrever).
- **Sem chave default**: sem `ZAPPROOF_PRIVATE_KEY` não emite, sem chave
  pública esperada não verifica — falha fechado.
- **Telefone**: `HMAC(pepper do tenant) + salt aleatório por recibo`
  (`phone_salt` no recibo); sem pepper, recusado.
- **MCP confinado**: `chain_file` dentro de `ZAPPROOF_DIR`; traversal e
  symlink para fora recusados; teto de linha no stdin; clamp de
  `protocolVersion`.
- **Alçada nega por padrão**: `allowed_actions` obrigatório; limite
  declarado exige o campo na ação relevante.
- **Allowlists** em recibo/agent/authorization/customer/action/pix/
  signature; sinônimos de telefone e chaves aninhadas recusados.
- **Emissão atômica**: lock exclusivo (`flock`) + `fsync`;
  `issue_and_append` não bifurca a cadeia sob concorrência.
- **Verify robusto**: estrutura/spec/spec_version validados; entrada
  malformada vira erro, nunca exceção.
- **JSON canônico NFC** e tetos de tamanho ao ler a cadeia.
- Schema `schema/zapproof-v0.2.json`; demo com chaves temporárias
  descartadas, imprimindo a pública e o comando de verificação.

## v0.1.0 — 2026-12-21

Primeira versão (não publicada; substituída pela v0.2.0 após auditoria).

- Especificação do recibo ZapProof v0.1 (`schema/zapproof-v0.1.json`):
  agente, autorização com alçada, cliente com hash de telefone e
  consentimento LGPD, ação (preço, desconto, Pix, pedido, promessa,
  handoff, consentimento, estorno, cancelamento), cadeia de hashes e
  assinatura HMAC-SHA256.
- Biblioteca Python só com stdlib, CLI `zapproof` e servidor MCP via stdio.
