# Segurança do ZapProof

Leia antes de usar em produção. O ZapProof é um padrão aberto em
construção, não um produto de compliance certificado.

## O que ele garante

- **Não-repúdio com Ed25519**: a chave privada fica só no emissor;
  qualquer um com a chave **pública** verifica, e quem só tem a pública
  não forja recibo. Implementação pura em Python (RFC 8032), testada
  contra os vetores oficiais, zero dependências.
- **Integridade**: qualquer alteração num recibo (preço, desconto, Pix,
  promessa) quebra o hash SHA-256 e a verificação falha.
- **Encadeamento**: remover ou reordenar recibos do meio quebra a cadeia
  `prev_hash -> hash` (truncar o fim é outro caso — ver "Truncamento e
  fork" nos limites). Emissão sob lock exclusivo com fsync, então
  emissores simultâneos não bifurcam a cadeia.
- **Alçada negando por padrão**: sem `allowed_actions` declarado, nada é
  autorizado; limite declarado exige o campo correspondente na ação
  (quote sem preço, pix_charge sem Pix: recusado). O piso de preço
  (`min_price_cents`) vale para o preço **efetivo** (cotado − desconto),
  e desconto maior que o preço cotado é recusado.
- **Allowlists**: chaves fora da lista em `agent`, `authorization`,
  `customer`, `action` e no recibo são recusadas — telefone cru e
  sinônimos (`telefone`, `whatsapp`, aninhados) não entram.
- **LGPD por desenho**: o telefone nunca entra cru. O recibo guarda
  `HMAC-SHA256(pepper do tenant, salt aleatório por recibo + telefone)`;
  o salt vai no recibo, o pepper nunca. Sem pepper, hash é recusado.
- **Falha fechado**: não existe chave default. Sem
  `ZAPPROOF_PRIVATE_KEY` não emite; sem chave pública esperada não
  verifica. Verificar contra a chave embutida no próprio recibo provaria
  só consistência interna, não autoria — por isso a verificação exige a
  chave pública esperada.
- **MCP confinado**: `chain_file` fica dentro de `ZAPPROOF_DIR`; path
  traversal e symlink para fora são recusados. Linhas e arquivos têm
  teto de tamanho.

## Limites honestos

- **No MCP, a autorização é declarada pelo chamador.** A `authorization`
  (principal, escopo, alçada) vem nos argumentos de `issue_receipt`, ou
  seja, do próprio agente. O recibo registra e assina essa declaração e
  barra ação fora da alçada **declarada** — isso é trilha de auditoria,
  não controle de acesso: um agente comprometido pode declarar uma alçada
  maior e o recibo vai guardar a declaração dele, assinada. Enforcement
  real exige a alçada vindo de configuração do servidor (variável de
  ambiente/arquivo fora do alcance do agente); está no roadmap e, até lá,
  trate a alçada do recibo como "o que o agente declarou", não como "o
  que o operador concedeu". Na biblioteca, quem chama `issue_receipt`
  deve passar a autorização vinda do operador, nunca montada pelo agente.
- **Chave privada vazada forja tudo.** Quem pegar a seed privada emite
  recibos indistinguíveis dos legítimos, inclusive com data passada.
  Guarde fora do Git, com permissão 0600, idealmente em cofre/HSM, e
  trate vazamento como incidente: rotacione o par e desconfie de recibos
  novos da chave antiga.
- **Recibo não prova que a conversa aconteceu.** Ele prova que um
  registro foi assinado por quem tem a chave e não foi alterado depois.
  Se o agente mentir na emissão, o recibo guarda a mentira assinada. A
  força vem de emitir no ato, encadear e guardar fora do alcance de quem
  opera o agente.
- **Ed25519 em Python puro não é tempo constante.** Contra side-channel
  local (mesma máquina, medição fina de tempo/cache), uma biblioteca
  auditada ou HSM é mais forte. Para o modelo de ameaça típico (auditoria
  posterior de recibos), a matemática é a do RFC 8032.
- **Pepper vazado + recibos expostos** permite testar telefones
  candidatos contra os hashes (o salt por recibo impede tabela pronta,
  mas não impede testar um número específico). Proteja o pepper como
  segredo do tenant.
- **Lacuna de spec: `promise` e `refund` sem campo monetário
  estruturado.** Na spec v0.2, `promise` exige só o texto da promessa e
  `refund` só o `order_id` — não há campo de valor obrigatório. Os
  limites monetários da alçada (`min_price_cents`, `max_pix_cents`,
  `max_discount_cents`) só incidem quando a ação traz
  `quoted_price_cents`/`discount_cents`/`pix.amount_cents`; uma promessa
  de preço só no texto ("fecho por R$ 1") ou um estorno de qualquer valor
  são registrados e assinados, mas **não** são barrados pela alçada.
  Quem usa deve incluir os campos monetários na ação sempre que houver
  valor envolvido. Fechar a lacuna — campo de valor estruturado e
  obrigatório para `promise`/`refund`, com os limites incidindo sobre
  ele — é item de roadmap e exige nova versão da spec.
- **Truncamento e fork não são detectados pela verificação sozinha.**
  `verify_chain`/`verify_chain_file` provam a integridade **interna** da
  cadeia apresentada: cada recibo íntegro, assinado pela chave esperada
  e encadeado no anterior. Mas apagar os últimos recibos (truncamento)
  deixa um prefixo perfeitamente válido, e quem tem a chave privada
  pode manter duas cadeias divergentes a partir do mesmo ponto (fork),
  cada uma internamente válida. Nada dentro do arquivo distingue "a
  cadeia inteira" de "um prefixo dela". Para detectar truncamento ou
  fork, ancore periodicamente o último hash (a ponta da cadeia) fora do
  alcance de quem opera o agente — por exemplo, publicar/enviar esse
  hash para um sistema independente, registro externo ou outra parte —
  e, ao verificar, exija que a cadeia apresentada termine exatamente
  no hash ancorado (ou o contenha como ancestral, se tiver crescido
  desde a âncora). Sem âncora externa, trate a verificação como prova
  de que aqueles recibos não foram alterados, não como prova de que
  nenhum recibo foi omitido.
- **Sem carimbo de tempo confiável.** `issued_at` é o relógio de quem emite.
- **Não é parecer jurídico.** Não substitui nota fiscal, contrato nem
  orientação sobre LGPD/Código de Defesa do Consumidor.

## Reportando problema

Abra uma issue no repositório descrevendo o problema. Não inclua chave
privada, pepper, telefone de cliente nem recibo real com dado pessoal.
