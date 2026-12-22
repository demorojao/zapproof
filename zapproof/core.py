"""ZapProof core: emissão de recibos verificáveis para agentes de WhatsApp.

Somente biblioteca padrão do Python. Assinatura Ed25519 pura (RFC 8032,
ver ed25519.py): chave privada só no emissor, chave pública verifica.
Sem chave configurada, falha fechado — não existe chave default.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import unicodedata
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from . import ed25519

VERSION = "0.2.4"
SPEC_VERSION = "0.2"
ZERO_HASH = "0" * 64

MAX_LINE_BYTES = 1_000_000
MAX_CHAIN_RECEIPTS = 100_000
MAX_CHAIN_BYTES = 100_000_000

ACTION_TYPES = (
    "quote", "discount", "pix_charge", "order_created", "promise",
    "handoff_human", "consent", "refund", "cancellation",
)

AGENT_KEYS = frozenset({"id", "name", "operator"})
AUTHORIZATION_KEYS = frozenset({"principal", "scope", "limits"})
LIMIT_KEYS = frozenset(
    {"allowed_actions", "max_discount_cents", "min_price_cents", "max_pix_cents"}
)
CUSTOMER_KEYS = frozenset({"phone_hash", "phone_salt", "lgpd_consent"})
ACTION_KEYS = frozenset(
    {"type", "quoted_price_cents", "discount_cents", "pix", "order_id",
     "promise", "reversible"}
)
PIX_KEYS = frozenset({"amount_cents", "txid"})
RECEIPT_KEYS = frozenset(
    {"spec", "spec_version", "receipt_id", "issued_at", "agent",
     "authorization", "customer", "action", "prev_hash", "hash", "signature"}
)
SIGNATURE_KEYS = frozenset({"alg", "public_key", "value"})

REQUIRED_ACTION_FIELDS = {
    "quote": ("quoted_price_cents",),
    "discount": ("quoted_price_cents", "discount_cents"),
    "pix_charge": ("pix",),
    "order_created": ("order_id",),
    "promise": ("promise",),
    "handoff_human": (),
    "consent": (),
    "refund": ("order_id",),
    "cancellation": ("order_id",),
}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX128 = re.compile(r"^[0-9a-f]{128}$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")


class AuthorizationError(ValueError):
    """Ação fora da alçada autorizada para o agente."""


class ConfigurationError(ValueError):
    """Chave/pepper ausente: falha fechado, sem default público."""


def _nfc(value: Any) -> Any:
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("chaves do recibo devem ser strings")
            nk = unicodedata.normalize("NFC", k)
            if nk in out:
                raise ValueError(f"chave duplicada após normalização NFC: {nk!r}")
            out[nk] = _nfc(v)
        return out
    if isinstance(value, (list, tuple)):
        return [_nfc(v) for v in value]
    return value


def canonical_json(data: Any) -> str:
    """JSON canônico: NFC (M2), chaves ordenadas, sem espaços, UTF-8."""
    return json.dumps(
        _nfc(data), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _key_bytes(key: Any, *, env_var: str, label: str, size: int = 32) -> bytes:
    raw = key if key is not None else os.environ.get(env_var)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        raise ConfigurationError(
            f"{label} não configurada: passe o parâmetro ou defina {env_var}. "
            "Não existe chave default; sem chave, nada é emitido nem verificado."
        )
    if isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    elif isinstance(raw, str):
        try:
            data = bytes.fromhex(raw.strip())
        except ValueError:
            raise ConfigurationError(f"{label} deve ser hexadecimal de {size} bytes")
    else:
        raise ConfigurationError(f"{label} deve ser bytes ou hex de {size} bytes")
    if len(data) != size:
        raise ConfigurationError(f"{label} deve ter {size} bytes; tem {len(data)}")
    return data


def get_private_key(key: Any = None) -> bytes:
    return _key_bytes(key, env_var="ZAPPROOF_PRIVATE_KEY", label="chave privada")


def get_public_key(key: Any = None) -> bytes:
    return _key_bytes(key, env_var="ZAPPROOF_PUBLIC_KEY", label="chave pública")


def generate_keypair() -> tuple:
    """(privada_hex, publica_hex) — guarde a privada fora do Git."""
    seed, public = ed25519.generate_keypair()
    return seed.hex(), public.hex()


def public_key_from_private(key: Any = None) -> str:
    return ed25519.public_from_seed(get_private_key(key)).hex()


def _pepper_bytes(pepper: Any) -> bytes:
    raw = pepper if pepper is not None else os.environ.get("ZAPPROOF_PEPPER")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        raise ConfigurationError(
            "pepper não configurado: passe pepper= ou defina ZAPPROOF_PEPPER. "
            "Sem pepper por tenant, hash de telefone é recusado (LGPD)."
        )
    return raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)


def hash_phone(phone_e164: str, *, pepper: Any = None,
               salt: Optional[str] = None) -> dict:
    """HMAC(pepper do tenant) + salt aleatório por recibo (C3).

    Retorna {"phone_hash", "phone_salt"}; o salt vai no recibo, o pepper
    nunca. Mesmo telefone, salts diferentes, hashes diferentes.
    """
    if not isinstance(phone_e164, str) or not phone_e164.strip():
        raise ValueError("telefone deve ser string não vazia em formato E.164")
    phone = re.sub(r"[\s\-()]", "", phone_e164.strip())
    if salt is None:
        salt_bytes = secrets.token_bytes(16)
        salt = salt_bytes.hex()
    else:
        if not isinstance(salt, str) or not _HEX32.match(salt):
            raise ValueError("phone_salt deve ser hex de 16 bytes")
        salt_bytes = bytes.fromhex(salt)
    digest = hmac.new(
        _pepper_bytes(pepper),
        b"zapproof:phone:v2:" + salt_bytes + b":" + phone.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"phone_hash": digest, "phone_salt": salt}


def verify_phone(phone_e164: str, customer: dict, *, pepper: Any = None) -> bool:
    if not isinstance(customer, dict):
        return False
    try:
        expected = hash_phone(phone_e164, pepper=pepper,
                              salt=customer.get("phone_salt"))
    except (ValueError, ConfigurationError):
        return False
    return hmac.compare_digest(expected["phone_hash"],
                               str(customer.get("phone_hash", "")))


def make_customer(phone_e164: str, *, lgpd_consent: bool,
                  pepper: Any = None) -> dict:
    return {**hash_phone(phone_e164, pepper=pepper),
            "lgpd_consent": bool(lgpd_consent)}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_allowlist(obj: Any, allowed: frozenset, label: str) -> list:
    if not isinstance(obj, dict):
        return [f"{label} deve ser objeto"]
    # Chaves podem vir de chamada de biblioteca com tipos mistos (int, str,
    # tupla...): ordenar por repr nunca levanta TypeError (N3) e mantém o
    # contrato "validate_structure/verify nunca levantam".
    extra = sorted(set(obj) - allowed, key=repr)
    if extra:
        return [f"{label} com chave(s) não permitida(s): {extra}"]
    return []


def validate_structure(receipt: Any) -> list:
    """Valida formato do recibo (H2/H4/M1). Retorna erros; nunca levanta."""
    errors: list = []
    if not isinstance(receipt, dict):
        return ["recibo deve ser um objeto JSON"]
    if not receipt:
        return ["recibo vazio"]
    errors += _check_allowlist(receipt, RECEIPT_KEYS, "recibo")
    missing = sorted(RECEIPT_KEYS - set(receipt))
    if missing:
        errors.append(f"campo(s) obrigatório(s) ausente(s): {missing}")
    if receipt.get("spec") != "zapproof":
        errors.append(f"spec inválida: {receipt.get('spec')!r}")
    if receipt.get("spec_version") != SPEC_VERSION:
        errors.append(
            f"spec_version inválida: {receipt.get('spec_version')!r} "
            f"(esperado {SPEC_VERSION!r})"
        )
    for field in ("receipt_id", "issued_at"):
        if field in receipt and not (isinstance(receipt[field], str)
                                     and receipt[field]):
            errors.append(f"{field} deve ser string não vazia")
    for field in ("prev_hash", "hash"):
        if field in receipt and not (isinstance(receipt[field], str)
                                     and _HEX64.match(receipt[field])):
            errors.append(f"{field} deve ser SHA-256 em hex (64 chars)")

    agent = receipt.get("agent")
    errors += _check_allowlist(agent, AGENT_KEYS, "agent")
    if isinstance(agent, dict):
        for field in ("id", "name", "operator"):
            if not (isinstance(agent.get(field), str) and agent[field]):
                errors.append(f"agent.{field} obrigatório (string não vazia)")

    auth = receipt.get("authorization")
    errors += _check_allowlist(auth, AUTHORIZATION_KEYS, "authorization")
    if isinstance(auth, dict):
        for field in ("principal", "scope"):
            if not (isinstance(auth.get(field), str) and auth[field]):
                errors.append(f"authorization.{field} obrigatório")
        limits = auth.get("limits")
        errors += _check_allowlist(limits, LIMIT_KEYS, "authorization.limits")
        if isinstance(limits, dict):
            allowed = limits.get("allowed_actions")
            if not (isinstance(allowed, list) and allowed
                    and all(a in ACTION_TYPES for a in allowed)):
                errors.append(
                    "authorization.limits.allowed_actions obrigatório e não vazio"
                )
            for field in ("max_discount_cents", "min_price_cents", "max_pix_cents"):
                if field in limits and not (_is_int(limits[field])
                                            and limits[field] >= 0):
                    errors.append(f"limits.{field} deve ser inteiro >= 0")

    customer = receipt.get("customer")
    errors += _check_allowlist(customer, CUSTOMER_KEYS, "customer")
    if isinstance(customer, dict):
        if not (isinstance(customer.get("phone_hash"), str)
                and _HEX64.match(customer["phone_hash"])):
            errors.append("customer.phone_hash deve ser hex de 64 chars")
        if not (isinstance(customer.get("phone_salt"), str)
                and _HEX32.match(customer["phone_salt"])):
            errors.append("customer.phone_salt deve ser hex de 32 chars")
        if not isinstance(customer.get("lgpd_consent"), bool):
            errors.append("customer.lgpd_consent deve ser booleano")

    action = receipt.get("action")
    errors += _check_allowlist(action, ACTION_KEYS, "action")
    if isinstance(action, dict):
        atype = action.get("type")
        if atype not in ACTION_TYPES:
            errors.append(f"action.type inválido: {atype!r}")
        else:
            for field in REQUIRED_ACTION_FIELDS[atype]:
                if field not in action or action[field] is None:
                    errors.append(f"action.{field} obrigatório para '{atype}'")
        for field in ("quoted_price_cents", "discount_cents"):
            if field in action and not (_is_int(action[field])
                                        and action[field] >= 0):
                errors.append(f"action.{field} deve ser inteiro >= 0 (centavos)")
        if (_is_int(action.get("quoted_price_cents"))
                and _is_int(action.get("discount_cents"))
                and action["discount_cents"] > action["quoted_price_cents"]):
            errors.append(
                "action.discount_cents maior que action.quoted_price_cents"
            )
        if "pix" in action:
            pix = action["pix"]
            errors += _check_allowlist(pix, PIX_KEYS, "action.pix")
            if isinstance(pix, dict):
                if not (_is_int(pix.get("amount_cents"))
                        and pix["amount_cents"] >= 0):
                    errors.append("action.pix.amount_cents obrigatório, inteiro >= 0")
                if not (isinstance(pix.get("txid"), str) and pix["txid"]):
                    errors.append("action.pix.txid obrigatório")
        for field in ("order_id", "promise"):
            if field in action and not (isinstance(action[field], str)
                                        and action[field]):
                errors.append(f"action.{field} deve ser string não vazia")
        if "reversible" in action and not isinstance(action["reversible"], bool):
            errors.append("action.reversible deve ser booleano")

    sig = receipt.get("signature")
    errors += _check_allowlist(sig, SIGNATURE_KEYS, "signature")
    if isinstance(sig, dict):
        if sig.get("alg") != "Ed25519":
            errors.append(f"signature.alg inválido: {sig.get('alg')!r}")
        if not (isinstance(sig.get("public_key"), str)
                and _HEX64.match(sig["public_key"])):
            errors.append("signature.public_key deve ser hex de 64 chars")
        if not (isinstance(sig.get("value"), str)
                and _HEX128.match(sig["value"])):
            errors.append("signature.value deve ser hex de 128 chars")
    return errors


def check_authorization(action: dict, authorization: dict) -> None:
    """Nega por padrão (H1): sem alçada declarada não autoriza; limite
    presente exige o campo correspondente presente na ação.

    Entrada malformada (limite como string, desconto negativo etc.) vira
    AuthorizationError, nunca TypeError (N2). O piso de preço é comparado
    com o preço efetivo (cotado - desconto), não só com o cotado (N1), e
    desconto maior que o preço cotado é recusado (N10). O piso também
    incide sobre o valor do Pix: ação com Pix (ou pix_charge) e piso
    declarado exige pix.amount_cents >= piso, senão o agente burlava o
    piso cobrando um Pix simbólico (3ª auditoria).
    """
    if not isinstance(action, dict):
        raise AuthorizationError("action deve ser objeto: negar por padrão")
    if not isinstance(authorization, dict) or not authorization:
        raise AuthorizationError("authorization vazia: negar por padrão")
    extra_auth = _check_allowlist(authorization, AUTHORIZATION_KEYS,
                                  "authorization")
    if extra_auth:
        raise AuthorizationError("; ".join(extra_auth))
    if not (isinstance(authorization.get("principal"), str)
            and authorization["principal"]):
        raise AuthorizationError("authorization.principal obrigatório")
    if not (isinstance(authorization.get("scope"), str)
            and authorization["scope"]):
        raise AuthorizationError("authorization.scope obrigatório")
    limits = authorization.get("limits")
    if not isinstance(limits, dict) or not limits:
        raise AuthorizationError(
            "authorization.limits obrigatório: sem alçada declarada, negar"
        )
    extra_limits = _check_allowlist(limits, LIMIT_KEYS, "authorization.limits")
    if extra_limits:
        raise AuthorizationError("; ".join(extra_limits))
    allowed = limits.get("allowed_actions")
    if not (isinstance(allowed, list) and allowed
            and all(isinstance(a, str) and a in ACTION_TYPES for a in allowed)):
        raise AuthorizationError(
            "limits.allowed_actions obrigatório, não vazio e só com tipos "
            "de ação válidos: negar por padrão"
        )
    for field in ("max_discount_cents", "min_price_cents", "max_pix_cents"):
        if field in limits and not (_is_int(limits[field])
                                    and limits[field] >= 0):
            raise AuthorizationError(
                f"limits.{field} deve ser inteiro >= 0 (centavos); "
                f"recebido: {limits[field]!r}"
            )
    for field in ("quoted_price_cents", "discount_cents"):
        if field in action and not (_is_int(action[field])
                                    and action[field] >= 0):
            raise AuthorizationError(
                f"action.{field} deve ser inteiro >= 0 (centavos); "
                f"recebido: {action[field]!r}"
            )
    if action.get("type") not in allowed:
        raise AuthorizationError(
            f"ação {action.get('type')!r} fora da alçada; "
            f"permitidas: {sorted(allowed)}"
        )
    quoted = action.get("quoted_price_cents")
    discount = action.get("discount_cents", 0)
    if "discount_cents" in action and not _is_int(quoted):
        raise AuthorizationError(
            "desconto declarado exige action.quoted_price_cents presente"
        )
    if "discount_cents" in action and discount > quoted:
        raise AuthorizationError(
            f"desconto de {discount} centavos maior que o preço cotado "
            f"de {quoted} centavos"
        )
    max_discount = limits.get("max_discount_cents")
    if max_discount is not None and (
        action.get("type") == "discount" or "discount_cents" in action
    ):
        if not _is_int(action.get("discount_cents")):
            raise AuthorizationError(
                "limite de desconto declarado exige action.discount_cents presente"
            )
        if discount > max_discount:
            raise AuthorizationError(
                f"desconto de {discount} centavos acima do "
                f"limite de {max_discount}"
            )
    min_price = limits.get("min_price_cents")
    if min_price is not None and (
        action.get("type") in ("quote", "discount", "pix_charge", "order_created")
        or "quoted_price_cents" in action
    ):
        if not _is_int(quoted):
            raise AuthorizationError(
                "piso de preço declarado exige action.quoted_price_cents presente"
            )
        # N1: o piso vale para o preço que o cliente efetivamente paga.
        effective_price = quoted - discount
        if effective_price < min_price:
            raise AuthorizationError(
                f"preço efetivo de {effective_price} centavos "
                f"(cotado {quoted} - desconto {discount}) abaixo do "
                f"piso autorizado de {min_price}"
            )
    if min_price is not None and (
        action.get("type") == "pix_charge" or "pix" in action
    ):
        # O valor efetivamente cobrado via Pix também respeita o piso:
        # sem isto, promise/pix_charge com Pix de 100 centavos passava
        # por baixo de um piso de 5000 (quoted alto ou ausente).
        pix = action.get("pix")
        if not isinstance(pix, dict) or not _is_int(pix.get("amount_cents")):
            raise AuthorizationError(
                "piso de preço declarado exige action.pix.amount_cents "
                "presente (inteiro, centavos) em ação com Pix"
            )
        if pix["amount_cents"] < min_price:
            raise AuthorizationError(
                f"Pix de {pix['amount_cents']} centavos abaixo do "
                f"piso autorizado de {min_price}"
            )
    max_pix = limits.get("max_pix_cents")
    if max_pix is not None and (
        action.get("type") == "pix_charge" or "pix" in action
    ):
        pix = action.get("pix")
        if not isinstance(pix, dict) or not _is_int(pix.get("amount_cents")):
            raise AuthorizationError(
                "limite de Pix declarado exige action.pix.amount_cents presente"
            )
        if pix["amount_cents"] < 0:
            raise AuthorizationError(
                "action.pix.amount_cents deve ser inteiro >= 0 (centavos)"
            )
        if pix["amount_cents"] > max_pix:
            raise AuthorizationError(
                f"Pix de {pix['amount_cents']} centavos acima do limite de {max_pix}"
            )


def receipt_body(receipt: dict) -> dict:
    return {k: v for k, v in receipt.items() if k not in ("hash", "signature")}


def compute_hash(receipt: dict) -> str:
    return sha256_hex(canonical_json(receipt_body(receipt)))


def issue_receipt(
    *,
    agent: dict,
    authorization: dict,
    customer: dict,
    action: dict,
    prev_hash: str = ZERO_HASH,
    private_key: Any = None,
    issued_at: Optional[str] = None,
) -> dict:
    """Emite recibo assinado com Ed25519 e encadeado ao anterior.

    private_key: seed hex/bytes ou ZAPPROOF_PRIVATE_KEY; sem chave,
    ConfigurationError. customer via make_customer()/hash_phone().
    """
    seed = get_private_key(private_key)
    if not isinstance(action, dict) or action.get("type") not in ACTION_TYPES:
        raise ValueError(
            f"tipo de ação inválido: "
            f"{action.get('type') if isinstance(action, dict) else action!r}; "
            f"válidos: {ACTION_TYPES}"
        )
    check_authorization(action, authorization)
    receipt = {
        "spec": "zapproof",
        "spec_version": SPEC_VERSION,
        "receipt_id": str(uuid.uuid4()),
        "issued_at": issued_at or datetime.now(timezone.utc).isoformat(),
        "agent": agent,
        "authorization": authorization,
        "customer": customer,
        "action": action,
        "prev_hash": prev_hash,
    }
    probe = {**receipt, "hash": ZERO_HASH,
             "signature": {"alg": "Ed25519", "public_key": "0" * 64,
                           "value": "0" * 128}}
    errors = validate_structure(probe)
    if errors:
        raise ValueError("recibo inválido: " + "; ".join(errors))
    receipt = _nfc(receipt)
    receipt["hash"] = compute_hash(receipt)
    receipt["signature"] = {
        "alg": "Ed25519",
        "public_key": ed25519.public_from_seed(seed).hex(),
        "value": ed25519.sign(seed, receipt["hash"].encode("utf-8")).hex(),
    }
    return receipt


def _locked(path: str):
    # O_NOFOLLOW (quando disponível): se o .lock for um symlink plantado,
    # a abertura falha (ELOOP) em vez de travar/gravar no alvo do link.
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path + ".lock", flags, 0o666)
    fh = os.fdopen(fd, "a+", encoding="utf-8")

    class _Lock:
        def __enter__(self):
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            return fh

        def __exit__(self, *exc):
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            finally:
                fh.close()
            return False

    return _Lock()


def _append_locked(path: str, receipt: dict) -> None:
    line = canonical_json(receipt) + "\n"
    if len(line.encode("utf-8")) > MAX_LINE_BYTES:
        raise ValueError("recibo excede o tamanho máximo de linha")
    # O_NOFOLLOW também no arquivo de dados (não só no .lock): se path
    # for um symlink plantado — inclusive trocado entre a checagem da
    # ponta e esta abertura (TOCTOU) — a abertura falha (ELOOP) em vez
    # de anexar recibo no alvo do link.
    flags = (os.O_WRONLY | os.O_CREAT | os.O_APPEND
             | getattr(os, "O_NOFOLLOW", 0))
    fd = os.open(path, flags, 0o666)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


def append_receipt(path: str, receipt: dict) -> None:
    """Anexa recibo já emitido sob lock exclusivo, com fsync (H3/L1).

    Contrato explícito: esta função NÃO emite nem autentica recibo.
    Ela valida a estrutura (validate_structure: allowlists, campos
    obrigatórios, formatos) e o encadeamento, mas NÃO confere hash,
    assinatura Ed25519 nem alçada — recibo estruturalmente válido com
    assinatura falsa seria anexado. Quem emite deve usar
    issue_receipt()/issue_and_append() com a chave privada do operador;
    quem recebe uma cadeia de terceiros deve verificar com
    verify_chain()/verify_chain_file() e a chave pública esperada antes
    de confiar nela. Nunca anexe recibo vindo de fonte não confiável
    esperando que esta função o autentique.

    Recibo estruturalmente inválido é recusado com ValueError antes de
    qualquer gravação. Dentro do lock, confere que
    receipt["prev_hash"] é exatamente o hash do último recibo da cadeia
    (ou ZERO_HASH, se vazia/inexistente): recibo emitido contra outra
    ponta — corrida, reuso ou bifurcação — também é recusado com
    ValueError e nada é gravado (4ª auditoria).
    """
    errors = validate_structure(receipt)
    if errors:
        raise ValueError(
            "recibo estruturalmente inválido, nada gravado: "
            + "; ".join(errors)
        )
    with _locked(path):
        expected = last_hash(path)
        prev = receipt.get("prev_hash") if isinstance(receipt, dict) else None
        if prev != expected:
            raise ValueError(
                f"prev_hash {prev!r} não confere com a ponta atual da "
                f"cadeia {expected!r}: recibo recusado, nada gravado"
            )
        _append_locked(path, receipt)


def read_chain(path: str, *, max_line_bytes: int = MAX_LINE_BYTES,
               max_receipts: int = MAX_CHAIN_RECEIPTS,
               max_bytes: int = MAX_CHAIN_BYTES) -> list:
    """Lê a cadeia com tetos de tamanho (M4); estourar é erro.

    Linha corrompida/parcial (ex.: leitura concorrente com escrita) vira
    ValueError com o número da linha — nunca JSONDecodeError/
    UnicodeDecodeError vazando para quem chama (N5). JSON profundamente
    aninhado (RecursionError do parser) e ValueError genérico do
    json.loads (ex.: inteiro com dígitos demais) também viram esse
    ValueError com a linha (3ª auditoria). Quem verifica usa
    verify_chain_file(), que converte isso em erro na lista.

    O arquivo de dados é aberto com O_NOFOLLOW (quando disponível):
    symlink plantado no lugar da cadeia faz a leitura falhar (ELOOP,
    OSError) em vez de ler o alvo do link — fecha o TOCTOU entre uma
    checagem de caminho anterior e esta abertura. Cadeia acessada por
    symlink legítimo deve ser referenciada pelo caminho real.
    """
    receipts = []
    total = 0
    line_no = 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        while True:
            raw = fh.readline(max_line_bytes + 2)
            if not raw:
                break
            line_no += 1
            total += len(raw)
            if total > max_bytes:
                raise ValueError("arquivo de cadeia excede o tamanho máximo")
            # Teto vale para o conteúdo, sem o terminador (\n ou \r\n):
            # linha de max_line_bytes + 1 sem \n no EOF também estoura
            # (off-by-one da 4ª auditoria, mesmo do MCP/N6).
            content = raw
            if content.endswith(b"\n"):
                content = content[:-1]
                if content.endswith(b"\r"):
                    content = content[:-1]
            if len(content) > max_line_bytes:
                raise ValueError("linha da cadeia excede o tamanho máximo")
            line = raw.strip()
            if not line:
                continue
            if len(receipts) >= max_receipts:
                raise ValueError("cadeia excede o número máximo de recibos")
            try:
                receipts.append(json.loads(line.decode("utf-8")))
            except (ValueError, RecursionError) as exc:
                # ValueError cobre JSONDecodeError, UnicodeDecodeError e
                # erros genéricos do parser (ex.: limite de dígitos de
                # inteiro); RecursionError cobre JSON aninhado demais.
                raise ValueError(
                    f"linha {line_no} da cadeia não é JSON válido: {exc}"
                ) from exc
    return receipts


def last_hash(path: str) -> str:
    """Hash da ponta da cadeia; ZERO_HASH se vazia/inexistente.

    Ponta corrompida (último item sem hash SHA-256 válido) levanta
    ValueError em vez de mascarar como cadeia vazia: anexar por cima de
    cadeia quebrada falha fechado.
    """
    try:
        chain = read_chain(path)
    except FileNotFoundError:
        return ZERO_HASH
    if not chain:
        return ZERO_HASH
    last = chain[-1]
    if not (isinstance(last, dict) and isinstance(last.get("hash"), str)
            and _HEX64.match(last["hash"])):
        raise ValueError(
            "ponta da cadeia corrompida: último recibo sem hash válido"
        )
    return last["hash"]


def issue_and_append(path: str, **issue_kwargs) -> dict:
    """Emite e anexa atomicamente sob lock (H3): prev_hash, emissão e
    gravação sem outro emissor no meio; a cadeia não bifurca."""
    with _locked(path):
        receipt = issue_receipt(prev_hash=last_hash(path), **issue_kwargs)
        _append_locked(path, receipt)
        return receipt
