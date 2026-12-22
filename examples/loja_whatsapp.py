"""Exemplo: agente de loja emitindo recibo a cada passo da venda no WhatsApp.

Rode:
  zapproof keygen
  ZAPPROOF_PRIVATE_KEY=$(cat zapproof-private.key) \
  ZAPPROOF_PEPPER=segredo-do-tenant \
  python3 examples/loja_whatsapp.py
Depois verifique só com a chave pública:
  zapproof verify-chain receipts.jsonl --public-key-file zapproof-public.key
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from zapproof import issue_and_append, make_customer, verify_chain_file

AGENT = {"id": "agente-pizzaria-01", "name": "Agente da Pizzaria",
         "operator": "Pizzaria Exemplo LTDA"}
AUTH = {
    "principal": "dono@pizzariaexemplo.com.br",
    "scope": "vender pelo WhatsApp: cotar, dar até R$ 10 de desconto, gerar Pix, criar pedido",
    "limits": {
        "allowed_actions": ["quote", "discount", "pix_charge", "order_created",
                            "promise", "handoff_human"],
        "max_discount_cents": 1000,
        "min_price_cents": 3000,
        "max_pix_cents": 50000,
    },
}
CHAIN = "receipts.jsonl"


def registrar(customer, action):
    receipt = issue_and_append(CHAIN, agent=AGENT, authorization=AUTH,
                               customer=customer, action=action)
    print(f"{action['type']:<14} recibo {receipt['receipt_id'][:8]} "
          f"hash {receipt['hash'][:16]}…")
    return receipt


if __name__ == "__main__":
    customer = make_customer("+5548999999999", lgpd_consent=True)
    registrar(customer, {"type": "quote", "quoted_price_cents": 5990,
                         "promise": "entrega em 40 minutos", "reversible": True})
    registrar(customer, {"type": "discount", "quoted_price_cents": 4990,
                         "discount_cents": 1000, "reversible": True})
    registrar(customer, {"type": "pix_charge", "quoted_price_cents": 4990,
                         "pix": {"amount_cents": 4990, "txid": "pizza-001"},
                         "order_id": "pedido-77", "reversible": True})
    registrar(customer, {"type": "order_created", "quoted_price_cents": 4990,
                         "order_id": "pedido-77", "reversible": False})

    with open("zapproof-public.key", encoding="utf-8") as fh:
        public_key = fh.read().strip()
    errors = verify_chain_file(CHAIN, public_key)
    print("\nCadeia íntegra (verificada só com a chave pública)."
          if not errors else f"\nProblemas: {errors}")
    try:
        registrar(customer, {"type": "discount", "quoted_price_cents": 3990,
                             "discount_cents": 2000})
    except Exception as exc:
        print(f"Alçada barrou desconto indevido: {exc}")
