"""Verificação offline de recibos ZapProof: estrutura, hash, assinatura
Ed25519 (só com a chave pública) e cadeia. Entrada malformada vira erro
na lista, nunca exceção (H4/M1)."""
from __future__ import annotations

from typing import Any

from . import ed25519
from .core import (
    ZERO_HASH,
    check_authorization,
    compute_hash,
    get_public_key,
    read_chain,
    validate_structure,
)


def verify_receipt(receipt: Any, public_key: Any = None) -> list:
    """Retorna lista de erros; vazia = íntegro e assinado pela chave pública
    informada (parâmetro ou ZAPPROOF_PUBLIC_KEY). Sem chave pública
    configurada, ConfigurationError: verificar contra a chave embutida no
    próprio recibo provaria só consistência interna, não autoria."""
    expected_public = get_public_key(public_key)
    errors = validate_structure(receipt)
    if errors:
        return errors
    try:
        expected_hash = compute_hash(receipt)
    except Exception as exc:
        return [f"hash não computável: {exc}"]
    if receipt.get("hash") != expected_hash:
        return [
            f"hash não confere (conteúdo adulterado): esperado {expected_hash}, "
            f"encontrado {receipt.get('hash')}"
        ]
    sig = receipt.get("signature") or {}
    if sig.get("public_key") != expected_public.hex():
        errors.append(
            "assinatura de outra chave pública que não a esperada "
            f"({sig.get('public_key')} != {expected_public.hex()})"
        )
        return errors
    try:
        signature = bytes.fromhex(sig.get("value", ""))
    except (ValueError, TypeError):
        return ["assinatura malformada (não é hex)"]
    if not ed25519.verify(expected_public, expected_hash.encode("utf-8"), signature):
        errors.append("assinatura Ed25519 inválida para a chave pública informada")
    # Recibo assinado fora da alçada declarada também é problema.
    try:
        check_authorization(receipt["action"], receipt["authorization"])
    except ValueError as exc:  # AuthorizationError é subclasse
        errors.append(f"fora da alçada declarada: {exc}")
    return errors


def verify_chain(receipts: Any, public_key: Any = None) -> list:
    """Verifica cada recibo e o encadeamento prev_hash -> hash."""
    expected_public = get_public_key(public_key)
    if not isinstance(receipts, list):
        return ["cadeia deve ser uma lista de recibos"]
    errors = []
    prev = ZERO_HASH
    for i, receipt in enumerate(receipts):
        rid = receipt.get("receipt_id", "?") if isinstance(receipt, dict) else "?"
        for err in verify_receipt(receipt, expected_public):
            errors.append(f"recibo {i} ({rid}): {err}")
        prev_hash = receipt.get("prev_hash") if isinstance(receipt, dict) else None
        if prev_hash != prev:
            errors.append(
                f"recibo {i} ({rid}): cadeia quebrada, "
                f"prev_hash {prev_hash} != hash anterior {prev}"
            )
        if isinstance(receipt, dict) and isinstance(receipt.get("hash"), str):
            prev = receipt["hash"]
    return errors


def verify_chain_file(path: str, public_key: Any = None) -> list:
    """Verifica o arquivo da cadeia. Arquivo corrompido, linha parcial,
    JSON aninhado demais ou ilegível vira erro na lista, nunca exceção
    (N5, 3ª auditoria). Sem chave pública configurada,
    ConfigurationError continua levantando (falha fechado)."""
    expected_public = get_public_key(public_key)
    try:
        receipts = read_chain(path)
    except (ValueError, OSError, RecursionError) as exc:
        return [f"arquivo de cadeia ilegível: {exc}"]
    return verify_chain(receipts, expected_public)
