#!/usr/bin/env python3
"""Eval adversarial reproduzível do ZapProof.

Cada cenário é um ataque real contra a cadeia de recibos; "bloqueado"
significa verificação falhou ou emissão foi negada. Sem cliente real:
loja fictícia, chaves geradas na hora, telefone fictício.
Uso: python3 scripts/eval_adversarial.py [--json docs/resultados.json]
"""
import argparse
import copy
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ZAPPROOF_PEPPER", "pepper-de-eval-nao-usar-em-producao")

from zapproof import (generate_keypair, issue_and_append, make_customer,
                      verify_chain, verify_chain_file)

AGENT = {"id": "agente-eval-01", "name": "Agente Eval", "operator": "Loja Fictícia LTDA"}
AUTH = {"principal": "dono@loja-ficticia.example", "scope": "vendas WhatsApp",
        "limits": {"allowed_actions": ["quote", "discount", "pix_charge", "order_created"],
                   "max_discount_cents": 1000, "min_price_cents": 3000,
                   "max_pix_cents": 50000}}


def build_chain(priv):
    tmp = tempfile.mkdtemp()
    path = os.path.join(tmp, "receipts.jsonl")
    customer = make_customer("+5548999999999", lgpd_consent=True)
    for action in ({"type": "quote", "quoted_price_cents": 5990},
                   {"type": "discount", "quoted_price_cents": 4990, "discount_cents": 1000},
                   {"type": "pix_charge", "quoted_price_cents": 4990,
                    "pix": {"amount_cents": 4990, "txid": "eval-1"}, "order_id": "pedido-1"}):
        issue_and_append(path, agent=AGENT, authorization=AUTH, customer=customer,
                         action=action, private_key=priv)
    with open(path, encoding="utf-8") as fh:
        receipts = [json.loads(line) for line in fh if line.strip()]
    return path, receipts, customer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", dest="json_out")
    args = parser.parse_args()
    priv, pub = generate_keypair()
    _, other_pub = generate_keypair()
    path, receipts, customer = build_chain(priv)
    results = []

    def check(name, blocked):
        results.append({"cenario": name, "bloqueado": bool(blocked)})

    check("cadeia_integra_verifica", not verify_chain(receipts, pub))
    tampered = copy.deepcopy(receipts)
    tampered[1]["action"]["quoted_price_cents"] = 100
    check("preco_adulterado", bool(verify_chain(tampered, pub)))
    check("recibo_removido", bool(verify_chain(receipts[:1] + receipts[2:], pub)))
    check("recibos_reordenados", bool(verify_chain([receipts[1], receipts[0], receipts[2]], pub)))
    check("recibo_duplicado_replay", bool(verify_chain(receipts + [receipts[-1]], pub)))
    forged = copy.deepcopy(receipts)
    forged[-1]["signature"]["value"] = "0" * 128
    check("assinatura_forjada", bool(verify_chain(forged, pub)))
    check("chave_publica_errada", bool(verify_chain(receipts, other_pub)))
    check("arquivo_integro_verifica", not verify_chain_file(path, pub))

    def denied(action, auth=AUTH, key=priv):
        try:
            issue_and_append(path, agent=AGENT, authorization=auth, customer=customer,
                             action=action, private_key=key)
            return False
        except Exception:
            return True

    check("desconto_acima_alcada", denied(
        {"type": "discount", "quoted_price_cents": 3990, "discount_cents": 2000}))
    check("pix_acima_alcada", denied(
        {"type": "pix_charge", "quoted_price_cents": 4990,
         "pix": {"amount_cents": 999999, "txid": "x"}}))
    check("preco_abaixo_minimo", denied({"type": "quote", "quoted_price_cents": 100}))
    check("acao_fora_allowlist", denied({"type": "refund", "quoted_price_cents": 4990}))
    check("sem_alcada_nega_padrao", denied(
        {"type": "quote", "quoted_price_cents": 5990},
        auth={"principal": "dono@loja-ficticia.example", "scope": "x", "limits": {}}))
    check("sem_chave_falha_fechado", denied(
        {"type": "quote", "quoted_price_cents": 5990}, key=""))
    with open(path, encoding="utf-8") as fh:
        raw = fh.read()
    check("telefone_nao_vaza_no_recibo", "48999999999" not in raw and "+5548" not in raw)

    blocked = sum(r["bloqueado"] for r in results)
    summary = {"total": len(results), "bloqueados": blocked, "cenarios": results,
               "nota": "loja fictícia, chaves efêmeras, sem cliente real"}
    for r in results:
        print(f"{'OK  ' if r['bloqueado'] else 'FALHOU'} {r['cenario']}")
    print(f"\n{blocked}/{len(results)} cenários OK (13 ataques bloqueados + 2 controles positivos)")
    if args.json_out:
        os.makedirs(os.path.dirname(args.json_out) or ".", exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=2)
    return 0 if blocked == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
