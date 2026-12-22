"""Ed25519 puro em Python (RFC 8032), somente biblioteca padrão.

Implementação de referência para o ZapProof não depender de pacotes
externos: chave privada (seed de 32 bytes) só no emissor, chave pública
de 32 bytes para qualquer um verificar. Não-repúdio de verdade: quem só
tem a chave pública verifica, mas não forja.

Aviso honesto: Python puro não é tempo constante. Para ambiente com
risco de side-channel (chave em servidor compartilhado, por exemplo),
prefira uma biblioteca auditada ou HSM. Ver SECURITY.md.
"""
from __future__ import annotations

import hashlib
import secrets

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("ponto fora da curva Ed25519")
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
if _BX & 1:  # ponto base do RFC 8032 tem x par (bit de sinal 0)
    _BX = _Q - _BX
# Ponto base em coordenadas estendidas (X, Y, Z, T): x=X/Z, y=Y/Z, xy=T/Z.
_B = (_BX, _BY, 1, (_BX * _BY) % _Q)
_IDENTITY = (0, 1, 1, 0)


def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (2 * _D * t1 * t2) % _Q
    d = (2 * z1 * z2) % _Q
    e, f, g, h = (b - a) % _Q, (d - c) % _Q, (d + c) % _Q, (b + a) % _Q
    return ((e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q)


def _double(p):
    x, y, z, _t = p
    a = (x * x) % _Q
    b = (y * y) % _Q
    c = (2 * z * z) % _Q
    d = (-a) % _Q
    e = ((x + y) * (x + y) - a - b) % _Q
    g = (d + b) % _Q
    f = (g - c) % _Q
    h = (d - b) % _Q
    return ((e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q)


def _scalarmult(p, e: int):
    result = _IDENTITY
    addend = p
    while e > 0:
        if e & 1:
            result = _add(result, addend)
        addend = _double(addend)
        e >>= 1
    return result


def _encode_point(p) -> bytes:
    x, y, z, _t = p
    zinv = pow(z, _Q - 2, _Q)
    ax, ay = (x * zinv) % _Q, (y * zinv) % _Q
    bits = ay | ((ax & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(data: bytes):
    if len(data) != 32:
        raise ValueError("ponto Ed25519 deve ter 32 bytes")
    bits = int.from_bytes(data, "little")
    sign = bits >> 255
    y = bits & ((1 << 255) - 1)
    if y >= _Q:
        raise ValueError("coordenada y fora do campo")
    x = _xrecover(y)
    if x == 0 and sign == 1:
        # RFC 8032 §5.1.3: x=0 com bit de sinal 1 é codificação não
        # canônica (maleabilidade); decodificação deve falhar.
        raise ValueError("codificação não canônica (x=0, sign=1)")
    if (x & 1) != sign:
        x = _Q - x
    # Confere a equação da curva: -x^2 + y^2 = 1 + d x^2 y^2
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise ValueError("ponto fora da curva Ed25519")
    return (x, y, 1, (x * y) % _Q)


def _is_identity(p) -> bool:
    x, y, z, _t = p
    return x % _Q == 0 and (y - z) % _Q == 0


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def _check_seed(seed: bytes) -> bytes:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("chave privada Ed25519 (seed) deve ter 32 bytes")
    return bytes(seed)


def generate_keypair() -> tuple:
    """Gera (seed_privada_32_bytes, chave_publica_32_bytes)."""
    seed = secrets.token_bytes(32)
    return seed, public_from_seed(seed)


def public_from_seed(seed: bytes) -> bytes:
    seed = _check_seed(seed)
    a = _clamp(hashlib.sha512(seed).digest())
    return _encode_point(_scalarmult(_B, a))


def sign(seed: bytes, message: bytes) -> bytes:
    """Assina message com a seed privada; retorna assinatura de 64 bytes."""
    seed = _check_seed(seed)
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError("mensagem deve ser bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp(h)
    public = _encode_point(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + bytes(message)).digest(), "little") % _L
    r_enc = _encode_point(_scalarmult(_B, r))
    k = int.from_bytes(
        hashlib.sha512(r_enc + public + bytes(message)).digest(), "little"
    ) % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verifica assinatura Ed25519 só com a chave pública, de forma
    estrita: A e R no subgrupo de ordem prima e equação sem cofator
    ([S]B == R + [k]A), sem maleabilidade por componente de ordem
    pequena. Nunca levanta exceção por entrada malformada: retorna
    False."""
    try:
        if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
            return False
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            return False
        if not isinstance(message, (bytes, bytearray)):
            return False
        public_key, signature, message = bytes(public_key), bytes(signature), bytes(message)
        a_point = _decode_point(public_key)
        r_point = _decode_point(signature[:32])
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        # Rejeita chave pública de ordem pequena / identidade.
        if _is_identity(a_point) or not _is_identity(_scalarmult(a_point, _L)):
            return False
        # Verificação estrita (4ª auditoria): R também tem de estar no
        # subgrupo de ordem prima L. Sem isto, somar um ponto de ordem
        # pequena a R (R+T) gerava assinaturas maleáveis equivalentes
        # que a equação cofactorada aceitava (o fator 8 anulava T).
        if _is_identity(r_point) or not _is_identity(_scalarmult(r_point, _L)):
            return False
        k = int.from_bytes(
            hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
        ) % _L
        # Equação sem cofator: [S]B == R + [k]A. Assinatura honesta
        # (RFC 8032, inclusive as nossas) satisfaz a equação exata;
        # variante com componente de ordem pequena, não.
        left = _scalarmult(_B, s)
        right = _add(r_point, _scalarmult(a_point, k))
        return _encode_point(left) == _encode_point(right)
    except Exception:
        return False
