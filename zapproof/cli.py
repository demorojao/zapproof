"""CLI do ZapProof: keygen, demo, verify-chain e issue.

Chaves Ed25519: privada só no emissor (arquivo 0600 ou
ZAPPROOF_PRIVATE_KEY), pública para verificar (--public-key,
--public-key-file ou ZAPPROOF_PUBLIC_KEY). Sem chave, falha fechado.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .core import (
    ConfigurationError,
    generate_keypair,
    issue_and_append,
    make_customer,
    read_chain,
)
from .verify import verify_chain_file

DEMO_AGENT = {"id": "agente-loja-01", "name": "Agente da Loja Exemplo",
              "operator": "Loja Exemplo LTDA"}
DEMO_AUTH = {
    "principal": "dono@lojaexemplo.com.br",
    "scope": "vendas no WhatsApp: cotar, descontar até o limite, gerar Pix e criar pedido",
    "limits": {
        "allowed_actions": ["quote", "discount", "pix_charge", "order_created",
                            "promise", "handoff_human", "consent"],
        "max_discount_cents": 2000,
        "min_price_cents": 5000,
        "max_pix_cents": 100000,
    },
}
# Pepper só do demo, para o telefone fictício; em produção é segredo do tenant.
DEMO_PEPPER = "zapproof-demo-pepper-nao-use-em-producao"


def _read_key_file(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


def _private_key(args):
    if getattr(args, "private_key_file", None):
        return _read_key_file(args.private_key_file)
    return None  # cai para ZAPPROOF_PRIVATE_KEY; sem ela, ConfigurationError


def _public_key(args):
    if getattr(args, "public_key", None):
        return args.public_key
    if getattr(args, "public_key_file", None):
        return _read_key_file(args.public_key_file)
    return None


def cmd_keygen(args) -> int:
    for path in (args.private_key_file, args.public_key_file):
        if os.path.exists(path) and not args.force:
            print(f"erro: {path} já existe (use --force para sobrescrever)",
                  file=sys.stderr)
            return 2
    private_hex, public_hex = generate_keypair()
    fd = os.open(args.private_key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(private_hex + "\n")
    os.chmod(args.private_key_file, 0o600)
    with open(args.public_key_file, "w", encoding="utf-8") as fh:
        fh.write(public_hex + "\n")
    print(f"chave privada gravada em {args.private_key_file} (0600) — "
          "guarde fora do Git, nunca compartilhe")
    print(f"chave pública gravada em {args.public_key_file}")
    print(f"ZAPPROOF_PUBLIC_KEY={public_hex}")
    return 0


def cmd_demo(args) -> int:
    # Chaves temporárias em memória: a privada do demo é descartada e
    # nunca gravada; a pública impressa é o que verifica a cadeia.
    private_hex, public_hex = generate_keypair()
    customer = make_customer("+5511999999999", lgpd_consent=True,
                             pepper=DEMO_PEPPER)
    actions = [
        {"type": "quote", "quoted_price_cents": 19990,
         "promise": "entrega em 2 dias úteis", "reversible": True},
        {"type": "discount", "quoted_price_cents": 17990,
         "discount_cents": 2000, "reversible": True},
        {"type": "pix_charge", "quoted_price_cents": 17990,
         "pix": {"amount_cents": 17990, "txid": "demo-txid-001"},
         "order_id": "pedido-1001", "reversible": True},
        {"type": "order_created", "quoted_price_cents": 17990,
         "order_id": "pedido-1001", "reversible": False},
    ]
    for action in actions:
        receipt = issue_and_append(
            args.out, agent=DEMO_AGENT, authorization=DEMO_AUTH,
            customer=customer, action=action, private_key=private_hex,
        )
        print(f"recibo emitido: {action['type']:<14} hash={receipt['hash'][:16]}…")
    print(f"\n{len(actions)} recibos gravados em {args.out} "
          "(chave privada do demo descartada, não foi gravada)")
    print(f"ZAPPROOF_PUBLIC_KEY={public_hex}")
    print(f"Verifique com: python3 -m zapproof.cli verify-chain {args.out} "
          f"--public-key {public_hex}")
    return 0


def cmd_verify_chain(args) -> int:
    try:
        errors = verify_chain_file(args.file, _public_key(args))
    except ConfigurationError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2
    if errors:
        print(f"FALHOU: {len(errors)} problema(s) em {args.file}")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(f"OK: cadeia íntegra, {len(read_chain(args.file))} recibo(s) "
          f"verificados em {args.file}")
    return 0


def cmd_issue(args) -> int:
    try:
        receipt = issue_and_append(
            args.out,
            agent=json.loads(args.agent_json),
            authorization=json.loads(args.authorization_json),
            customer=json.loads(args.customer_json),
            action=json.loads(args.action_json),
            private_key=_private_key(args),
        )
    except ConfigurationError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(receipt, ensure_ascii=False, indent=2))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="zapproof", description="Recibo verificável para agentes de WhatsApp")
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="gera par de chaves Ed25519")
    p_keygen.add_argument("--private-key-file", default="zapproof-private.key")
    p_keygen.add_argument("--public-key-file", default="zapproof-public.key")
    p_keygen.add_argument("--force", action="store_true")
    p_keygen.set_defaults(func=cmd_keygen)

    p_demo = sub.add_parser("demo", help="emite cadeia de exemplo com chaves temporárias")
    p_demo.add_argument("--out", default="receipts.jsonl")
    p_demo.set_defaults(func=cmd_demo)

    p_verify = sub.add_parser("verify-chain",
                              help="verifica estrutura, hash, assinatura e encadeamento")
    p_verify.add_argument("file")
    p_verify.add_argument("--public-key", default=None,
                          help="chave pública Ed25519 em hex")
    p_verify.add_argument("--public-key-file", default=None)
    p_verify.set_defaults(func=cmd_verify_chain)

    p_issue = sub.add_parser("issue", help="emite um recibo a partir de JSON")
    p_issue.add_argument("--out", default="receipts.jsonl")
    p_issue.add_argument("--private-key-file", default=None)
    p_issue.add_argument("--agent-json", required=True)
    p_issue.add_argument("--authorization-json", required=True)
    p_issue.add_argument("--customer-json", required=True)
    p_issue.add_argument("--action-json", required=True)
    p_issue.set_defaults(func=cmd_issue)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
