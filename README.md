# ZapProof

[![CI](https://github.com/demorojao/zapproof/actions/workflows/ci.yml/badge.svg)](https://github.com/demorojao/zapproof/actions/workflows/ci.yml)
[![Licença Apache-2.0](https://img.shields.io/badge/licen%C3%A7a-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**Recibo verificável para agentes de IA que vendem pelo WhatsApp no Brasil.**

Seu agente prometeu um preço, deu desconto, gerou um Pix e criou o pedido.
Semana que vem o cliente diz que o preço era outro. Quem prova?

O ZapProof emite, a cada ação do agente, um recibo assinado com **Ed25519**
e encadeado: quem autorizou, qual era a alçada, o que foi prometido, o
preço falado, o desconto, o Pix gerado, o consentimento LGPD e se a ação é
reversível. A chave privada fica só no emissor; qualquer um com a chave
**pública** verifica — e quem só tem a pública não forja. Adulterou um
dígito, a verificação falha. Removeu um recibo, a cadeia quebra.

Log editável é história. Recibo verificável é prova.

## Como funciona

```mermaid
flowchart LR
    A[Agente no WhatsApp] -->|preço, desconto, Pix, pedido| B[ZapProof emite recibo]
    B --> C{Dentro da alçada?}
    C -->|não| D[Ação barrada]
    C -->|sim| E[Recibo Ed25519 encadeado]
    E --> F[receipts.jsonl]
    F --> G[Qualquer um com a chave pública verifica offline]
```

1. O dono gera o par de chaves (`zapproof keygen`) e define a alçada:
   ações permitidas, desconto máximo, preço mínimo, Pix máximo. Sem
   alçada declarada, nega por padrão.
2. A cada ação, o agente emite um recibo assinado com a chave privada.
   Fora da alçada, não emite: barra.
3. Cada recibo carrega o hash do anterior. A cadeia inteira se verifica
   offline, só com a chave pública, sem servidor e sem conta.

## O que o recibo prova — e o que não prova

| Prova | Não prova |
|---|---|
| O registro não foi alterado depois de emitido | Que a conversa aconteceu exatamente assim |
| Foi assinado por quem tem a chave privada do emissor (não-repúdio) | Que o cliente leu ou entendeu a promessa |
| Quem autorizou o agente e qual era a alçada | Pagamento efetivo (isso é o extrato/Pix) |
| Preço, desconto, Pix e promessa registrados no ato | Horário absoluto (relógio de quem emite) |
| Nenhum recibo foi removido da cadeia | Conformidade jurídica completa da operação |
| Telefone protegido por HMAC com pepper + salt (LGPD) | Se a chave privada vazar, quem pegou forja recibos |

Limites completos em [SECURITY.md](SECURITY.md).

## Instalação

```bash
git clone https://github.com/demorojao/zapproof
cd zapproof
pip install -e .
```

Python 3.10+, zero dependências — Ed25519 puro em Python (RFC 8032),
só biblioteca padrão.

## Demo em 10 segundos

```bash
zapproof demo
# imprime a chave pública temporária e o comando de verificação
zapproof verify-chain receipts.jsonl --public-key <chave-impressa>
# OK: cadeia íntegra, 4 recibo(s) verificados em receipts.jsonl
```

A chave privada do demo é temporária e descartada, nunca gravada. Agora
altere um dígito do preço em `receipts.jsonl` e verifique de novo: a
verificação falha e aponta o recibo adulterado.

## Uso de verdade

```bash
zapproof keygen   # privada em zapproof-private.key (0600), pública em zapproof-public.key
export ZAPPROOF_PRIVATE_KEY=$(cat zapproof-private.key)   # só no emissor
export ZAPPROOF_PEPPER="segredo-do-seu-tenant"            # hash de telefone
```

Sem chave configurada, o ZapProof **falha fechado**: não existe chave
default. Quem verifica só precisa da chave pública:

```bash
zapproof verify-chain receipts.jsonl --public-key-file zapproof-public.key
```

## Uso na biblioteca

```python
from zapproof import issue_and_append, make_customer

customer = make_customer("+5511999999999", lgpd_consent=True)  # ZAPPROOF_PEPPER
receipt = issue_and_append(
    "receipts.jsonl",
    agent={"id": "agente-01", "name": "Agente da Loja", "operator": "Loja LTDA"},
    authorization={
        "principal": "dono@loja.com.br",
        "scope": "vendas no WhatsApp",
        "limits": {
            "allowed_actions": ["quote", "discount", "pix_charge", "order_created"],
            "max_discount_cents": 2000,
            "min_price_cents": 5000,
            "max_pix_cents": 100000,
        },
    },
    customer=customer,
    action={"type": "pix_charge", "quoted_price_cents": 17990,
            "pix": {"amount_cents": 17990, "txid": "abc123"},
            "order_id": "pedido-1001"},
)  # chave privada via ZAPPROOF_PRIVATE_KEY
```

Exemplo completo de uma venda: [`examples/loja_whatsapp.py`](examples/loja_whatsapp.py).

## Servidor MCP: para outras IAs descobrirem e usarem

```json
{
  "mcpServers": {
    "zapproof": {
      "command": "zapproof-mcp",
      "env": {
        "ZAPPROOF_PRIVATE_KEY": "<seed privada em hex>",
        "ZAPPROOF_PUBLIC_KEY": "<chave pública em hex>",
        "ZAPPROOF_DIR": "/caminho/dos/recibos"
      }
    }
  }
}
```

Ferramentas: `issue_receipt` e `verify_chain`. O `chain_file` é confinado
a `ZAPPROOF_DIR` — path traversal e symlink para fora são recusados.

Atenção ao modelo de ameaça: no MCP, a `authorization` (principal, escopo
e alçada) é **declarada pelo chamador** nos argumentos da ferramenta. O
recibo prova o que foi declarado e barra ação fora da alçada declarada —
é trilha de auditoria, **não** enforcement contra um agente comprometido,
que poderia declarar a alçada que quisesse. Enforcement de verdade exige
a alçada vindo de configuração do servidor (ambiente/arquivo fora do
alcance do agente), item do roadmap. Detalhes em [SECURITY.md](SECURITY.md).

## Especificação

Formato do recibo v0.2 em [`schema/zapproof-v0.2.json`](schema/zapproof-v0.2.json)
(JSON Schema). Tipos de ação: `quote`, `discount`, `pix_charge`,
`order_created`, `promise`, `handoff_human`, `consent`, `refund`,
`cancellation`. Valores sempre em centavos, inteiros. JSON canônico em
NFC, então acento composto ou decomposto gera o mesmo hash.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Cobrem vetores oficiais do RFC 8032, emissão, verificação só com chave
pública, adulteração, quebra de cadeia, alçada negando por padrão,
allowlists, pepper/salt de telefone, concorrência com lock, limites de
tamanho, CLI e MCP via stdio. CI roda em Python 3.10, 3.11 e 3.12.

## Demo pública, eval adversarial e observabilidade

- Demo: https://demorojao.github.io/zapproof/ (GitHub Pages, pasta `docs/`)
- Eval adversarial reproduzível: **13/13 ataques bloqueados** + 2 controles
  positivos (preço adulterado, remoção/reordenação/replay de recibo,
  assinatura forjada, alçada estourada, falha fechada sem chave, telefone
  sem vazar). Rode: `python3 scripts/eval_adversarial.py`
- Logs estruturados JSON sem PII: `from zapproof import trace_issue, log_verify`
- Case curto: [CASE.md](CASE.md)

Publicação no PyPI preparada (metadados/classifiers/MANIFEST), aguardando
credencial e aprovação do autor — hoje instale pelo GitHub.

## Roadmap

- Campo monetário estruturado e obrigatório para `promise` e `refund`
  (nova versão da spec): hoje essas ações não exigem valor, então os
  limites monetários da alçada só incidem se a ação trouxer
  `quoted_price_cents`/`pix` — promessa de preço só no texto e estorno
  sem valor são registrados, mas não barrados. Lacuna conhecida,
  detalhada em [SECURITY.md](SECURITY.md)
- Alçada por configuração do servidor MCP (enforcement, não só declaração
  do chamador)
- Carimbo de tempo confiável
- Adaptadores para plataformas de agente de WhatsApp
- Registro/descoberta do padrão para agentes

## Licença

Apache-2.0. Veja [LICENSE](LICENSE). Contribuições: [CONTRIBUTING.md](CONTRIBUTING.md).
English summary: [README.en.md](README.en.md).
