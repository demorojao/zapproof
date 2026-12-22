"""Servidor MCP (stdio, JSON-RPC 2.0) do ZapProof.

Ferramentas issue_receipt e verify_chain para qualquer agente MCP.
Segurança: chain_file confinado a ZAPPROOF_DIR (C4), emissão exige
ZAPPROOF_PRIVATE_KEY, verificação exige ZAPPROOF_PUBLIC_KEY, linha de
stdin com teto de tamanho (M4). Somente biblioteca padrão.
"""
from __future__ import annotations

import json
import os
import sys

from .core import MAX_LINE_BYTES, VERSION, issue_and_append
from .verify import verify_chain_file

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]

TOOLS = [
    {
        "name": "issue_receipt",
        "description": (
            "Emite um recibo ZapProof assinado com Ed25519 e encadeado para "
            "uma ação de agente de WhatsApp (preço falado, desconto, Pix, "
            "pedido, promessa, handoff, consentimento LGPD). Barra ação fora "
            "da alçada declarada na chamada: a authorization vem do chamador, "
            "então o recibo é trilha de auditoria da declaração, não "
            "enforcement contra agente comprometido (ver SECURITY.md). "
            "chain_file é relativo a ZAPPROOF_DIR."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["agent", "authorization", "customer", "action"],
            "properties": {
                "agent": {"type": "object"},
                "authorization": {"type": "object"},
                "customer": {"type": "object"},
                "action": {"type": "object"},
                "chain_file": {"type": "string", "default": "receipts.jsonl"},
            },
        },
    },
    {
        "name": "verify_chain",
        "description": (
            "Verifica offline estrutura, hash, assinatura Ed25519 e "
            "encadeamento de um arquivo de recibos ZapProof (.jsonl) "
            "dentro de ZAPPROOF_DIR."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["chain_file"],
            "properties": {"chain_file": {"type": "string"}},
        },
    },
]


def resolve_chain_path(chain_file) -> str:
    """Confina chain_file ao diretório base ZAPPROOF_DIR (C4).

    Recusa path traversal (../), caminho absoluto fora da base e symlink
    que aponte para fora. Sem ZAPPROOF_DIR, a base é o diretório atual.
    """
    if not isinstance(chain_file, str) or not chain_file.strip():
        raise ValueError("chain_file deve ser string não vazia")
    base = os.path.realpath(os.environ.get("ZAPPROOF_DIR") or os.getcwd())
    candidate = chain_file if os.path.isabs(chain_file) else os.path.join(base, chain_file)
    resolved = os.path.realpath(candidate)
    if resolved == base or os.path.commonpath([base, resolved]) != base:
        raise ValueError(
            f"chain_file fora do diretório permitido (ZAPPROOF_DIR): {chain_file!r}"
        )
    if not resolved.endswith(".jsonl"):
        raise ValueError("chain_file deve terminar em .jsonl")
    parent = os.path.dirname(resolved)
    if parent and not os.path.isdir(parent):
        raise ValueError(f"diretório de chain_file não existe: {parent}")
    return resolved


def _result(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle(request: dict):
    if not isinstance(request, dict):
        return _error(None, -32600, "requisição deve ser um objeto JSON-RPC")
    method = request.get("method")
    req_id = request.get("id")
    params = request.get("params") or {}
    if not isinstance(params, dict):
        params = {}

    if method == "initialize":
        requested = params.get("protocolVersion")
        # L2: clamp — só ecoa versão suportada; desconhecida/futura cai
        # para a mais recente que este servidor realmente fala.
        version = (requested if requested in SUPPORTED_PROTOCOL_VERSIONS
                   else LATEST_PROTOCOL_VERSION)
        return _result(req_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "zapproof", "version": VERSION},
        })
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return _result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            args = {}
        try:
            if name == "issue_receipt":
                path = resolve_chain_path(args.get("chain_file", "receipts.jsonl"))
                payload = issue_and_append(
                    path,
                    agent=args["agent"], authorization=args["authorization"],
                    customer=args["customer"], action=args["action"],
                    private_key=None,  # ZAPPROOF_PRIVATE_KEY; sem ela, falha
                )
            elif name == "verify_chain":
                path = resolve_chain_path(args["chain_file"])
                errors = verify_chain_file(path)  # ZAPPROOF_PUBLIC_KEY
                payload = {"ok": not errors, "errors": errors}
            else:
                return _error(req_id, -32602, f"ferramenta desconhecida: {name}")
        except Exception as exc:
            return _result(req_id, {
                "content": [{"type": "text", "text": f"erro: {exc}"}],
                "isError": True,
            })
        return _result(req_id, {
            "content": [{"type": "text",
                         "text": json.dumps(payload, ensure_ascii=False)}],
            "isError": False,
        })
    if req_id is None:
        return None
    return _error(req_id, -32601, f"método não suportado: {method}")


def _content_len(raw: bytes) -> int:
    """Tamanho da linha sem o terminador (\\n ou \\r\\n)."""
    if raw.endswith(b"\n"):
        raw = raw[:-1]
        if raw.endswith(b"\r"):
            raw = raw[:-1]
    return len(raw)


def main() -> None:
    stdin = sys.stdin.buffer
    while True:
        raw = stdin.readline(MAX_LINE_BYTES + 2)
        if not raw:
            break
        if _content_len(raw) > MAX_LINE_BYTES:
            # M4/N6: conteúdo acima do teto — inclusive linha de
            # MAX_LINE_BYTES + 1 sem \\n no EOF, que antes passava.
            # Descarta o restante dela e responde erro.
            while raw and not raw.endswith(b"\n"):
                raw = stdin.readline(MAX_LINE_BYTES + 2)
            response = _error(None, -32600, "linha excede o tamanho máximo")
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        line = raw.strip()
        if not line:
            continue
        try:
            request = json.loads(line.decode("utf-8"))
        except (ValueError, RecursionError):
            # CRÍTICO (4ª auditoria): linha malformada não derruba o
            # servidor. ValueError cobre JSONDecodeError,
            # UnicodeDecodeError e o ValueError genérico do parser
            # (ex.: inteiro com dígitos demais); RecursionError cobre
            # JSON profundamente aninhado. Descarta a linha e segue
            # atendendo as próximas requisições.
            continue
        response = handle(request)
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
