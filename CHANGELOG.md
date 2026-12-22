# Changelog

## v0.2.4 — 2026-12-22

Avisos finais da auditoria (veredito: publica). Formato do recibo não
muda (`spec_version` continua `0.2`).

- **`O_NOFOLLOW` também no arquivo de dados**: `_append_locked` e
  `read_chain` abrem a cadeia com `os.open` + `O_NOFOLLOW` (quando
  disponível), como já era feito no `.lock`. Symlink plantado no lugar
  da cadeia — inclusive trocado entre a checagem do caminho e a
  abertura (TOCTOU) — faz leitura e append falharem (ELOOP) em vez de
  ler/anexar no alvo do link. Cadeia acessada por symlink legítimo deve
  ser referenciada pelo caminho real.
- **`append_receipt` valida a estrutura antes de gravar** e o contrato
  ficou explícito na docstring: ela valida estrutura e encadeamento,
  mas não emite nem autentica (não confere hash, assinatura nem
  alçada). Emitir é `issue_receipt`/`issue_and_append`; confiar numa
  cadeia de terceiros exige `verify_chain`/`verify_chain_file` com a
  chave pública esperada.
- **Documentado (SECURITY)**: truncamento e fork — a verificação prova
  integridade interna da cadeia apresentada; apagar os últimos recibos
  deixa um prefixo válido e cadeias divergentes são cada uma
  internamente válidas. Detectar exige ancorar o último hash
  externamente e conferir a ponta contra a âncora.

## v0.2.3 — 2026-12-22

Correções da 4ª auditoria. Formato do recibo não muda
(`spec_version` continua `0.2`).

- **CRÍTICO — MCP não cai mais com linha malformada**: JSON profundamente
  aninhado (`RecursionError`) e `ValueError` genérico do parser (ex.:
  inteiro com dígitos demais) no stdin são descartados e o servidor
  segue atendendo; antes, uma única linha derrubava o processo.
- **Ed25519 com verificação estrita**: `R` fora do subgrupo de ordem
  prima `L` (componente de ordem pequena) é rejeitado e a equação é
  conferida sem cofator (`[S]B == R + [k]A`). Antes, somar um ponto de
  ordem pequena a `R` gerava assinaturas maleáveis equivalentes que a
  equação cofactorada aceitava. Vetores oficiais do RFC 8032 e
  assinaturas próprias continuam verificando.
- **`append_receipt` confere o encadeamento**: dentro do lock,
  `prev_hash` tem de ser exatamente o hash da ponta atual da cadeia
  (ou zero, se vazia); recibo de outra ponta é recusado e nada é
  gravado. Ponta corrompida também falha fechado em `last_hash`.
- **`read_chain` sem off-by-one**: o teto de linha vale para o conteúdo
  sem terminador; linha de `max_line_bytes + 1` sem `\n` no EOF é
  recusada (antes passava), e linha exatamente no teto com `\n`/`\r\n`
  é aceita.
- **Lock sem seguir symlink**: o arquivo `.lock` é aberto com
  `O_NOFOLLOW` quando disponível; symlink plantado faz a abertura
  falhar em vez de travar no alvo do link.
- **Documentado (README/SECURITY)**: lacuna de spec conhecida —
  `promise` e `refund` não exigem campo monetário estruturado na
  v0.2, então limites monetários da alçada não barram promessa de preço
  só no texto nem estorno sem valor; campo de valor obrigatório entrou
  no roadmap (nova versão da spec).

## v0.2.2 — 2026-12-22

Correções da 3ª auditoria. Formato do recibo não muda
(`spec_version` continua `0.2`).

- **Piso de preço também no Pix**: com `min_price_cents` declarado, ação
  com Pix (ou `pix_charge`) exige `pix.amount_cents` inteiro maior ou
  igual ao piso. Antes, `promise` com Pix simbólico e sem preço cotado,
  ou `pix_charge` com preço cotado alto e Pix baixo, burlavam o piso.
- **Leitura da cadeia robusta a recursão**: JSON profundamente aninhado
  (`RecursionError` do parser) e `ValueError` genérico do `json.loads`
  (ex.: inteiro com dígitos demais) em `read_chain` viram `ValueError`
  com o número da linha; `verify_chain_file` retorna o erro na lista,
  nunca levanta.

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
