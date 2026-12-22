# Changelog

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
