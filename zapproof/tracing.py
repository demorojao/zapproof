"""Logs estruturados (JSON) de emissão/verificação, sem PII.

Nunca registra telefone, chave privada, pepper ou texto da promessa:
só tipo de ação, prefixo do hash do recibo, resultado e duração.
Serve para observabilidade (stdout/stderr -> coletor) sem virar vazamento.
"""
import json
import sys
import time
from contextlib import contextmanager


def _emit(event, stream=None, **fields):
    record = {"event": event, "lib": "zapproof", **fields}
    print(json.dumps(record, ensure_ascii=False, sort_keys=True),
          file=stream or sys.stderr)


@contextmanager
def trace_issue(action_type, stream=None):
    """Mede emissão; registra ok/negado sem expor dados do cliente."""
    start = time.perf_counter()
    try:
        receipt_box = {}
        yield receipt_box
    except Exception as exc:  # alçada negou ou config faltando
        _emit("issue_denied", stream, action_type=action_type,
              error=type(exc).__name__,
              duration_ms=round((time.perf_counter() - start) * 1000, 2))
        raise
    receipt = receipt_box.get("receipt") or {}
    _emit("issue_ok", stream, action_type=action_type,
          receipt_hash_prefix=str(receipt.get("hash", ""))[:12],
          duration_ms=round((time.perf_counter() - start) * 1000, 2))


def log_verify(receipt_count, errors, stream=None):
    _emit("verify_chain", stream, receipts=receipt_count,
          ok=not errors, error_count=len(errors))
