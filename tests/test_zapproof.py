import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import unicodedata
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from zapproof import (  # noqa: E402
    AuthorizationError,
    ConfigurationError,
    append_receipt,
    canonical_json,
    generate_keypair,
    hash_phone,
    issue_and_append,
    issue_receipt,
    make_customer,
    read_chain,
    validate_structure,
    verify_chain,
    verify_chain_file,
    verify_phone,
    verify_receipt,
)
from zapproof import ed25519  # noqa: E402
from zapproof.core import check_authorization  # noqa: E402
from zapproof.mcp_server import handle, resolve_chain_path  # noqa: E402

PRIVATE_HEX, PUBLIC_HEX = generate_keypair()
PEPPER = "pepper-de-teste-do-tenant"
AGENT = {"id": "agente-01", "name": "Agente Loja", "operator": "Loja LTDA"}
AUTH = {
    "principal": "dono@loja.com.br",
    "scope": "vendas no WhatsApp",
    "limits": {
        "allowed_actions": ["quote", "discount", "pix_charge", "order_created"],
        "max_discount_cents": 2000,
        "min_price_cents": 5000,
        "max_pix_cents": 100000,
    },
}
CUSTOMER = make_customer("+5511999999999", lgpd_consent=True, pepper=PEPPER)


def issue(action, **kw):
    kw.setdefault("private_key", PRIVATE_HEX)
    return issue_receipt(agent=AGENT, authorization=copy.deepcopy(AUTH),
                         customer=CUSTOMER, action=action, **kw)


def make_chain(n=3):
    receipts, prev = [], "0" * 64
    actions = [
        {"type": "quote", "quoted_price_cents": 19990, "reversible": True},
        {"type": "discount", "quoted_price_cents": 17990,
         "discount_cents": 2000, "reversible": True},
        {"type": "pix_charge", "quoted_price_cents": 17990,
         "pix": {"amount_cents": 17990, "txid": "t1"},
         "order_id": "p1", "reversible": True},
    ]
    for action in actions[:n]:
        r = issue(action, prev_hash=prev)
        receipts.append(r)
        prev = r["hash"]
    return receipts


class TestEd25519RFC8032(unittest.TestCase):
    def test_vetor_oficial_rfc8032_teste1(self):
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        public = ed25519.public_from_seed(seed)
        self.assertEqual(
            public.hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        signature = ed25519.sign(seed, b"")
        self.assertEqual(
            signature.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ed25519.verify(public, b"", signature))

    def test_vetor_oficial_rfc8032_teste2(self):
        seed = bytes.fromhex(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        public = ed25519.public_from_seed(seed)
        self.assertEqual(
            public.hex(),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        signature = ed25519.sign(seed, bytes([0xAF, 0x82]))
        self.assertTrue(ed25519.verify(public, bytes([0xAF, 0x82]), signature))
        self.assertFalse(ed25519.verify(public, b"outra", signature))

    def test_publica_verifica_mas_nao_forja(self):
        [r] = make_chain(1)
        self.assertEqual(r["signature"]["alg"], "Ed25519")
        self.assertEqual(r["signature"]["public_key"], PUBLIC_HEX)
        self.assertEqual(verify_receipt(r, PUBLIC_HEX), [])
        outra_privada, outra_publica = generate_keypair()
        self.assertTrue(verify_receipt(r, outra_publica))


class TestSemChaveDefault(unittest.TestCase):
    def test_default_key_refused(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ConfigurationError):
                issue_receipt(agent=AGENT, authorization=AUTH, customer=CUSTOMER,
                              action={"type": "quote", "quoted_price_cents": 10000})
            [r] = make_chain(1)
            with self.assertRaises(ConfigurationError):
                verify_receipt(r)
            with self.assertRaises(ConfigurationError):
                hash_phone("+5511999999999")

    def test_chave_malformada_recusada(self):
        with self.assertRaises(ConfigurationError):
            issue({"type": "quote", "quoted_price_cents": 10000},
                  private_key="nao-e-hex")


class TestHashPhonePepperSalt(unittest.TestCase):
    def test_salts_diferentes_hashes_diferentes(self):
        a = hash_phone("+5511999999999", pepper=PEPPER)
        b = hash_phone("+5511999999999", pepper=PEPPER)
        self.assertNotEqual(a["phone_salt"], b["phone_salt"])
        self.assertNotEqual(a["phone_hash"], b["phone_hash"])
        for customer in (a, b):
            self.assertTrue(verify_phone("+5511999999999", customer, pepper=PEPPER))
            self.assertFalse(verify_phone("+5511888888888", customer, pepper=PEPPER))
            self.assertFalse(verify_phone("+5511999999999", customer,
                                          pepper="outro-tenant"))


class TestEmissaoEVerificacao(unittest.TestCase):
    def test_recibo_valido_verifica(self):
        [r] = make_chain(1)
        self.assertEqual(verify_receipt(r, PUBLIC_HEX), [])

    def test_cadeia_valida_verifica(self):
        self.assertEqual(verify_chain(make_chain(3), PUBLIC_HEX), [])

    def test_telefone_cru_e_sinonimos_recusados(self):
        for customer in (
            {"phone": "+5511999999999", "lgpd_consent": True},
            {**CUSTOMER, "telefone": "+5511999999999"},
            {**CUSTOMER, "whatsapp": "+5511999999999"},
            {**CUSTOMER, "contato": {"numero": "+5511999999999"}},
            {**CUSTOMER, "nome": "Cliente"},
        ):
            with self.assertRaises(ValueError, msg=str(customer)):
                issue_receipt(agent=AGENT, authorization=AUTH, customer=customer,
                              action={"type": "quote", "quoted_price_cents": 10000},
                              private_key=PRIVATE_HEX)

    def test_chaves_extras_recusadas(self):
        with self.assertRaises(ValueError):
            issue_receipt(agent={**AGENT, "api_key": "x"}, authorization=AUTH,
                          customer=CUSTOMER,
                          action={"type": "quote", "quoted_price_cents": 10000},
                          private_key=PRIVATE_HEX)
        with self.assertRaises(ValueError):
            issue({"type": "quote", "quoted_price_cents": 10000, "obs": "x"})
        auth = copy.deepcopy(AUTH)
        auth["limits"]["sem_limite"] = True
        with self.assertRaises(ValueError):
            issue_receipt(agent=AGENT, authorization=auth, customer=CUSTOMER,
                          action={"type": "quote", "quoted_price_cents": 10000},
                          private_key=PRIVATE_HEX)

    def test_tipo_de_acao_invalido(self):
        with self.assertRaises(ValueError):
            issue({"type": "hackear"})


class TestAdulteracao(unittest.TestCase):
    def test_preco_adulterado_falha(self):
        chain = make_chain(3)
        chain[1]["action"]["quoted_price_cents"] = 17991
        errors = verify_chain(chain, PUBLIC_HEX)
        self.assertTrue(any("adulterado" in e for e in errors), errors)

    def test_recibo_removido_quebra_cadeia(self):
        chain = make_chain(3)
        del chain[1]
        errors = verify_chain(chain, PUBLIC_HEX)
        self.assertTrue(any("cadeia quebrada" in e for e in errors), errors)

    def test_arquivo_adulterado_falha(self):
        chain = make_chain(3)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            for r in chain:
                append_receipt(path, r)
            self.assertEqual(verify_chain_file(path, PUBLIC_HEX), [])
            with open(path, encoding="utf-8") as fh:
                text = fh.read().replace("19990", "19991", 1)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            self.assertTrue(verify_chain_file(path, PUBLIC_HEX))
            self.assertEqual(len(read_chain(path)), 3)

    def test_verify_malformado_nao_explode(self):
        [r] = make_chain(1)
        casos = [
            {}, None, "texto", 42, [],
            {**r, "signature": "assinatura-como-string"},
            {**r, "signature": None},
            {**r, "signature": {"alg": "Ed25519", "public_key": 123, "value": []}},
            {**r, "spec": "outro"},
            {**r, "spec_version": "0.1"},
            {k: v for k, v in r.items() if k != "action"},
            {**r, "customer": {**CUSTOMER, "phone": "+5511999999999"}},
        ]
        for caso in casos:
            errors = verify_receipt(caso, PUBLIC_HEX)
            self.assertTrue(errors, caso)
        self.assertTrue(verify_chain([{}, None], PUBLIC_HEX))
        self.assertTrue(verify_chain("nao-e-lista", PUBLIC_HEX))


class TestAlcadasNegaPorPadrao(unittest.TestCase):
    def test_desconto_acima_do_limite(self):
        with self.assertRaises(AuthorizationError):
            issue({"type": "discount", "quoted_price_cents": 10000,
                   "discount_cents": 2001})

    def test_preco_abaixo_do_piso(self):
        with self.assertRaises(AuthorizationError):
            issue({"type": "quote", "quoted_price_cents": 4999})

    def test_pix_acima_do_limite(self):
        with self.assertRaises(AuthorizationError):
            issue({"type": "pix_charge",
                   "pix": {"amount_cents": 100001, "txid": "t"}})

    def test_acao_nao_permitida(self):
        with self.assertRaises(AuthorizationError):
            issue({"type": "refund", "order_id": "p1",
                   "quoted_price_cents": 10000, "discount_cents": 0})

    def test_authorization_vazia_falha(self):
        for auth in ({}, None, {"principal": "x"},
                     {"principal": "x", "scope": "y"},
                     {"principal": "x", "scope": "y", "limits": {}},
                     {"principal": "x", "scope": "y",
                      "limits": {"max_discount_cents": 10}}):
            with self.assertRaises(AuthorizationError, msg=str(auth)):
                check_authorization(
                    {"type": "quote", "quoted_price_cents": 10000}, auth)

    def test_limite_presente_exige_campo(self):
        # quote sem preço com piso declarado
        with self.assertRaises((AuthorizationError, ValueError)):
            issue({"type": "quote"})
        # pix_charge sem pix com limite de Pix declarado
        with self.assertRaises((AuthorizationError, ValueError)):
            issue({"type": "pix_charge", "quoted_price_cents": 10000,
                   "discount_cents": 0})
        # desconto sem discount_cents com limite declarado
        with self.assertRaises((AuthorizationError, ValueError)):
            issue({"type": "discount", "quoted_price_cents": 10000})


class TestReauditoriaDeepSeek(unittest.TestCase):
    """Regressões da reauditoria da v0.2 (achados N1-N6, N10)."""

    def auth(self, **limits):
        base = {"allowed_actions": ["quote", "discount", "pix_charge"]}
        base.update(limits)
        return {"principal": "dono@loja.com.br", "scope": "vendas",
                "limits": base}

    def test_n1_piso_vale_para_preco_efetivo(self):
        # quoted 10000 - desconto 9000 = 1000 < piso 5000: nega, mesmo com
        # o preço cotado acima do piso.
        auth = self.auth(min_price_cents=5000)
        with self.assertRaises(AuthorizationError):
            check_authorization(
                {"type": "discount", "quoted_price_cents": 10000,
                 "discount_cents": 9000}, auth)
        # Mesmo com teto de desconto declarado, efetivo abaixo do piso nega.
        auth = self.auth(min_price_cents=5000, max_discount_cents=1000)
        with self.assertRaises(AuthorizationError):
            check_authorization(
                {"type": "discount", "quoted_price_cents": 5500,
                 "discount_cents": 1000}, auth)
        # Efetivo exatamente no piso passa.
        check_authorization(
            {"type": "discount", "quoted_price_cents": 6000,
             "discount_cents": 1000}, auth)

    def test_n2_limites_malformados_nao_levantam_typeerror(self):
        action = {"type": "discount", "quoted_price_cents": 10000,
                  "discount_cents": 500}
        for limits in ({"max_discount_cents": "999"},
                       {"min_price_cents": "5000"},
                       {"max_pix_cents": "100"},
                       {"max_discount_cents": 10.5},
                       {"min_price_cents": True},
                       {"max_discount_cents": -1}):
            with self.assertRaises(AuthorizationError, msg=str(limits)):
                check_authorization(action, self.auth(**limits))
        # Ação malformada também vira AuthorizationError, não TypeError.
        for bad_action in ({"type": "discount",
                            "quoted_price_cents": "10000",
                            "discount_cents": 500},
                           {"type": "discount", "quoted_price_cents": 10000,
                            "discount_cents": "500"},
                           {"type": "pix_charge",
                            "pix": {"amount_cents": "100", "txid": "t"}},
                           "nao-e-dict", None):
            with self.assertRaises(AuthorizationError, msg=str(bad_action)):
                check_authorization(
                    bad_action,
                    self.auth(max_discount_cents=2000, min_price_cents=5000,
                              max_pix_cents=100000))

    def test_n3_chaves_de_tipos_mistos_nao_explodem(self):
        [r] = make_chain(1)
        casos = [
            {**r, 1: "a", "z": "b"},
            {**r, "agent": {**AGENT, 1: "a", "z": "b"}},
            {**r, "customer": {**CUSTOMER, (1, 2): "a", "z": "b"}},
            {1: "a", "z": "b"},
        ]
        for caso in casos:
            self.assertTrue(validate_structure(caso), caso)
            self.assertTrue(verify_receipt(caso, PUBLIC_HEX), caso)

    def test_n4_ed25519_rejeita_x_zero_sign_um(self):
        # y=1, x=0, bit de sinal 1: codificação não canônica (RFC 8032
        # §5.1.3). Decodificar deve falhar; verify retorna False.
        nao_canonico = (1 | (1 << 255)).to_bytes(32, "little")
        with self.assertRaises(ValueError):
            ed25519._decode_point(nao_canonico)
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        public = ed25519.public_from_seed(seed)
        signature = ed25519.sign(seed, b"")
        self.assertFalse(ed25519.verify(nao_canonico, b"", signature))
        self.assertFalse(
            ed25519.verify(public, b"", nao_canonico + signature[32:]))
        # A codificação canônica do mesmo ponto (sign=0) decodifica.
        canonico = (1).to_bytes(32, "little")
        ed25519._decode_point(canonico)

    def test_n5_arquivo_corrompido_vira_erro_na_lista(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            for r in make_chain(2):
                append_receipt(path, r)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write('{"linha": parcial, sem fechar\n')
            errors = verify_chain_file(path, PUBLIC_HEX)
            self.assertTrue(errors)
            self.assertIn("ilegível", errors[0])
            # read_chain levanta ValueError tipado, não JSONDecodeError cru.
            with self.assertRaises(ValueError) as ctx:
                read_chain(path)
            self.assertNotIsInstance(ctx.exception, json.JSONDecodeError)
            self.assertIn("linha 3", str(ctx.exception))
            # Arquivo inexistente também vira erro na lista.
            self.assertTrue(verify_chain_file(
                os.path.join(tmp, "nao-existe.jsonl"), PUBLIC_HEX))

    def test_n10_desconto_maior_que_preco_recusado(self):
        auth = self.auth()  # sem limites monetários: mesmo assim nega
        with self.assertRaises(AuthorizationError):
            check_authorization(
                {"type": "discount", "quoted_price_cents": 10000,
                 "discount_cents": 10001}, auth)
        with self.assertRaises(ValueError):
            issue_receipt(
                agent=AGENT, authorization=auth, customer=CUSTOMER,
                action={"type": "discount", "quoted_price_cents": 10000,
                        "discount_cents": 10001},
                private_key=PRIVATE_HEX)
        # Desconto igual ao preço (efetivo zero) sem piso declarado passa
        # na alçada; com piso, o N1 barra.
        check_authorization(
            {"type": "discount", "quoted_price_cents": 10000,
             "discount_cents": 10000}, auth)


class TestTerceiraAuditoriaDeepSeek(unittest.TestCase):
    """Regressões da 3ª auditoria: piso no Pix e recursão na leitura."""

    def auth(self, **limits):
        base = {"allowed_actions": ["quote", "discount", "pix_charge",
                                    "promise"]}
        base.update(limits)
        return {"principal": "dono@loja.com.br", "scope": "vendas",
                "limits": base}

    def test_piso_incide_sobre_pix_em_promise_sem_quoted(self):
        # Vetor da auditoria: promise com Pix de 100 e piso de 5000, sem
        # quoted_price_cents, não pode passar por baixo do piso.
        auth = self.auth(min_price_cents=5000)
        with self.assertRaises(AuthorizationError):
            check_authorization(
                {"type": "promise", "promise": "fecho por Pix",
                 "pix": {"amount_cents": 100, "txid": "t1"}}, auth)
        # Pix exatamente no piso passa.
        check_authorization(
            {"type": "promise", "promise": "fecho por Pix",
             "pix": {"amount_cents": 5000, "txid": "t1"}}, auth)

    def test_piso_incide_sobre_pix_em_pix_charge_com_quoted_alto(self):
        # Vetor da auditoria: quoted alto não salva Pix abaixo do piso.
        auth = self.auth(min_price_cents=5000)
        with self.assertRaises(AuthorizationError):
            check_authorization(
                {"type": "pix_charge", "quoted_price_cents": 10000,
                 "pix": {"amount_cents": 100, "txid": "t1"}}, auth)
        check_authorization(
            {"type": "pix_charge", "quoted_price_cents": 10000,
             "pix": {"amount_cents": 5000, "txid": "t1"}}, auth)

    def test_piso_com_pix_malformado_nega_sem_typeerror(self):
        auth = self.auth(min_price_cents=5000)
        for action in (
                {"type": "promise", "promise": "x", "pix": {"txid": "t"}},
                {"type": "promise", "promise": "x",
                 "pix": {"amount_cents": "5000", "txid": "t"}},
                {"type": "promise", "promise": "x",
                 "pix": {"amount_cents": True, "txid": "t"}},
                {"type": "promise", "promise": "x", "pix": "nao-e-dict"},
                {"type": "pix_charge", "quoted_price_cents": 10000}):
            with self.assertRaises(AuthorizationError, msg=str(action)):
                check_authorization(action, auth)

    def test_read_chain_json_aninhado_demais_vira_valueerror(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("[" * 10000 + "]" * 10000 + "\n")
            with self.assertRaises(ValueError) as ctx:
                read_chain(path)
            self.assertNotIsInstance(ctx.exception, RecursionError)
            self.assertIn("linha 1", str(ctx.exception))
            # verify_chain_file nunca levanta: erro na lista.
            errors = verify_chain_file(path, PUBLIC_HEX)
            self.assertTrue(errors)
            self.assertIn("ilegível", errors[0])

    def test_read_chain_valueerror_generico_do_parser(self):
        # Inteiro com dígitos demais: json.loads levanta ValueError que
        # não é JSONDecodeError; também vira ValueError com a linha.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("9" * 5000 + "\n")
            with self.assertRaises(ValueError) as ctx:
                read_chain(path)
            self.assertNotIsInstance(ctx.exception, json.JSONDecodeError)
            self.assertIn("linha 1", str(ctx.exception))
            errors = verify_chain_file(path, PUBLIC_HEX)
            self.assertTrue(errors)
            self.assertIn("ilegível", errors[0])


class TestQuartaAuditoriaDeepSeek(unittest.TestCase):
    """Regressões da 4ª auditoria: MCP, Ed25519 estrito, append, leitura."""

    def test_mcp_linha_malformada_nao_derruba_servidor(self):
        # CRÍTICO: JSON aninhado demais (RecursionError), inteiro com
        # dígitos demais (ValueError genérico) e UTF-8 inválido no stdin
        # são descartados; o servidor segue e responde a próxima linha.
        root = os.path.join(os.path.dirname(__file__), "..")
        request = json.dumps({"jsonrpc": "2.0", "id": 9,
                              "method": "tools/list"})
        entrada = (
            ("[" * 10000 + "]" * 10000 + "\n").encode()
            + ("9" * 5000 + "\n").encode()
            + b"\xff\xfe nao-e-utf8\n"
            + (request + "\n").encode()
        )
        proc = subprocess.run(
            [sys.executable, "-m", "zapproof.mcp_server"],
            input=entrada, capture_output=True, env=dict(os.environ),
            cwd=root, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        responses = [json.loads(line)
                     for line in proc.stdout.decode().splitlines()]
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["id"], 9)

    def test_ed25519_verify_estrito_rejeita_r_fora_do_subgrupo(self):
        # Variante maleável: R' = R + T, com T de ordem pequena (y=0,
        # ordem 4) e S recalculado para o k' de R'. A equação
        # cofactorada aceitava (o fator 8 anulava T); a verificação
        # estrita (R no subgrupo de ordem L + equação sem cofator)
        # rejeita. Assinatura honesta e vetor RFC continuam verificando.
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        public = ed25519.public_from_seed(seed)
        msg = b"teste"
        self.assertTrue(ed25519.verify(public, msg, ed25519.sign(seed, msg)))
        h = hashlib.sha512(seed).digest()
        a = ed25519._clamp(h)
        r = int.from_bytes(
            hashlib.sha512(h[32:] + msg).digest(), "little") % ed25519._L
        r_point = ed25519._scalarmult(ed25519._B, r)
        t_point = ed25519._decode_point((0).to_bytes(32, "little"))
        self.assertTrue(
            ed25519._is_identity(ed25519._scalarmult(t_point, 8)))
        self.assertFalse(
            ed25519._is_identity(ed25519._scalarmult(t_point, ed25519._L)))
        r2_enc = ed25519._encode_point(ed25519._add(r_point, t_point))
        k2 = int.from_bytes(
            hashlib.sha512(r2_enc + public + msg).digest(),
            "little") % ed25519._L
        s2 = (r + k2 * a) % ed25519._L
        variante = r2_enc + s2.to_bytes(32, "little")
        self.assertNotEqual(variante[:32], ed25519.sign(seed, msg)[:32])
        self.assertFalse(ed25519.verify(public, msg, variante))
        # R = identidade também é rejeitado.
        identidade = (1).to_bytes(32, "little")
        self.assertFalse(ed25519.verify(
            public, msg, identidade + (1).to_bytes(32, "little")))

    def test_append_receipt_confere_prev_hash_na_ponta(self):
        chain = make_chain(2)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            append_receipt(path, chain[0])
            # Recibo de outra ponta (prev_hash estranho): recusado,
            # nada gravado.
            estranho = issue(
                {"type": "quote", "quoted_price_cents": 10000},
                prev_hash="f" * 64)
            with self.assertRaises(ValueError):
                append_receipt(path, estranho)
            # Replay do primeiro (prev_hash zero com cadeia não vazia):
            # recusado também.
            with self.assertRaises(ValueError):
                append_receipt(path, chain[0])
            with self.assertRaises(ValueError):
                append_receipt(path, "nao-e-dict")
            self.assertEqual(len(read_chain(path)), 1)
            self.assertEqual(verify_chain_file(path, PUBLIC_HEX), [])
            # O próximo recibo certo encadeia normalmente.
            append_receipt(path, chain[1])
            self.assertEqual(verify_chain_file(path, PUBLIC_HEX), [])
            # Em cadeia inexistente, prev_hash diferente de zero recusa
            # e não cria o arquivo da cadeia.
            novo = os.path.join(tmp, "novo.jsonl")
            with self.assertRaises(ValueError):
                append_receipt(novo, chain[1])
            self.assertFalse(os.path.exists(novo))
            # Ponta corrompida (JSON válido sem hash) falha fechado,
            # não mascara como cadeia vazia.
            corrompido = os.path.join(tmp, "corrompido.jsonl")
            with open(corrompido, "w", encoding="utf-8") as fh:
                fh.write('{"foo": 1}\n')
            with self.assertRaises(ValueError):
                append_receipt(corrompido, chain[0])

    def test_read_chain_teto_sem_off_by_one_no_eof(self):
        # Conteúdo de 8 bytes: teto 7 recusa com ou sem \n (antes, sem
        # \n no EOF passava); teto 8 aceita sem terminador, com \n e
        # com \r\n.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            for dados, teto, ok in (
                    (b'{"a": 1}', 7, False),
                    (b'{"a": 1}\n', 7, False),
                    (b'{"a": 1}', 8, True),
                    (b'{"a": 1}\n', 8, True),
                    (b'{"a": 1}\r\n', 8, True)):
                with open(path, "wb") as fh:
                    fh.write(dados)
                if ok:
                    self.assertEqual(
                        read_chain(path, max_line_bytes=teto), [{"a": 1}],
                        (dados, teto))
                else:
                    with self.assertRaises(ValueError, msg=str((dados, teto))):
                        read_chain(path, max_line_bytes=teto)

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "sem O_NOFOLLOW")
    def test_lock_symlink_plantado_falha_fechado(self):
        [r] = make_chain(1)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            alvo = os.path.join(tmp, "alvo.txt")
            with open(alvo, "w", encoding="utf-8") as fh:
                fh.write("intacto")
            os.symlink(alvo, path + ".lock")
            with self.assertRaises(OSError):
                append_receipt(path, r)
            with open(alvo, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "intacto")
            self.assertFalse(os.path.exists(path))

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "sem O_NOFOLLOW")
    def test_arquivo_de_dados_symlink_falha_fechado(self):
        # O_NOFOLLOW também no arquivo de dados: symlink plantado no
        # lugar da cadeia não é lido nem anexado pelo alvo (TOCTOU).
        [r] = make_chain(1)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            alvo = os.path.join(tmp, "alvo.jsonl")
            with open(alvo, "w", encoding="utf-8") as fh:
                fh.write("intacto\n")
            os.symlink(alvo, path)
            with self.assertRaises(OSError):
                read_chain(path)
            # verify_chain_file converte em erro na lista, nunca levanta.
            erros = verify_chain_file(path, PUBLIC_HEX)
            self.assertTrue(erros)
            self.assertIn("ilegível", erros[0])
            with self.assertRaises(OSError):
                append_receipt(path, r)
            with self.assertRaises(OSError):
                issue_and_append(
                    path, agent=AGENT, authorization=AUTH,
                    customer=CUSTOMER,
                    action={"type": "quote", "quoted_price_cents": 10000},
                    private_key=PRIVATE_HEX)
            with open(alvo, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "intacto\n")

    def test_append_receipt_valida_estrutura_antes_de_gravar(self):
        [r] = make_chain(1)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            for invalido in (
                    {**r, "phone": "+5511999999999"},   # chave fora da allowlist
                    {k: v for k, v in r.items() if k != "signature"},
                    {**r, "spec_version": "0.1"},
                    {},
                    "nao-e-dict",
            ):
                with self.assertRaises(ValueError, msg=repr(invalido)[:80]):
                    append_receipt(path, invalido)
            # Nada gravado: nem o arquivo da cadeia foi criado.
            self.assertFalse(os.path.exists(path))
            # Recibo válido continua anexando normalmente.
            append_receipt(path, r)
            self.assertEqual(verify_chain_file(path, PUBLIC_HEX), [])


class TestCanonicalNFC(unittest.TestCase):
    def test_nfc_e_nfd_mesmo_hash(self):
        nfc = unicodedata.normalize("NFC", "promoção")
        nfd = unicodedata.normalize("NFD", "promoção")
        self.assertNotEqual(nfc, nfd)
        self.assertEqual(canonical_json({"chave": nfc}),
                         canonical_json({"chave": nfd}))
        self.assertEqual(canonical_json({nfc: 1}), canonical_json({nfd: 1}))


class TestConcorrenciaLock(unittest.TestCase):
    def test_emissoes_simultaneas_nao_bifurcam_cadeia(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            erros = []

            def emitir():
                try:
                    for _ in range(5):
                        issue_and_append(
                            path, agent=AGENT,
                            authorization=copy.deepcopy(AUTH),
                            customer=CUSTOMER,
                            action={"type": "quote",
                                    "quoted_price_cents": 10000,
                                    "discount_cents": 0},
                            private_key=PRIVATE_HEX)
                except Exception as exc:  # noqa: BLE001
                    erros.append(exc)

            threads = [threading.Thread(target=emitir) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(erros, [])
            chain = read_chain(path)
            self.assertEqual(len(chain), 20)
            self.assertEqual(verify_chain(chain, PUBLIC_HEX), [])


class TestLimitesDeTamanho(unittest.TestCase):
    def test_read_chain_recusa_linha_gigante_e_excesso(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "receipts.jsonl")
            for r in make_chain(3):
                append_receipt(path, r)
            with self.assertRaises(ValueError):
                read_chain(path, max_line_bytes=100)
            with self.assertRaises(ValueError):
                read_chain(path, max_receipts=2)
            with self.assertRaises(ValueError):
                read_chain(path, max_bytes=100)


class TestMCP(unittest.TestCase):
    def test_initialize_clamp_de_versao(self):
        init = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2999-01-01"}})
        self.assertEqual(init["result"]["protocolVersion"], "2025-03-26")
        init = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(init["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(init["result"]["serverInfo"]["name"], "zapproof")

    def test_chain_file_confinado(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "base")
            os.mkdir(base)
            fora = os.path.join(tmp, "fora.jsonl")
            with mock.patch.dict(os.environ, {"ZAPPROOF_DIR": base}):
                self.assertEqual(
                    resolve_chain_path("receipts.jsonl"),
                    os.path.join(os.path.realpath(base), "receipts.jsonl"))
                for ruim in ("../fora.jsonl", fora, "/etc/passwd.jsonl",
                             "sem-extensao", ""):
                    with self.assertRaises(ValueError, msg=ruim):
                        resolve_chain_path(ruim)
                link = os.path.join(base, "link.jsonl")
                os.symlink(fora, link)
                with self.assertRaises(ValueError):
                    resolve_chain_path("link.jsonl")

    def test_tools_call_issue_e_verify_via_stdio(self):
        with tempfile.TemporaryDirectory() as tmp:
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                    "name": "issue_receipt",
                    "arguments": {"agent": AGENT, "authorization": AUTH,
                                  "customer": CUSTOMER,
                                  "action": {"type": "quote",
                                             "quoted_price_cents": 19990,
                                             "discount_cents": 0},
                                  "chain_file": "receipts.jsonl"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                    "name": "verify_chain",
                    "arguments": {"chain_file": "receipts.jsonl"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                    "name": "verify_chain",
                    "arguments": {"chain_file": "../fora.jsonl"}}},
            ]
            env = dict(os.environ, ZAPPROOF_PRIVATE_KEY=PRIVATE_HEX,
                       ZAPPROOF_PUBLIC_KEY=PUBLIC_HEX, ZAPPROOF_DIR=tmp)
            proc = subprocess.run(
                [sys.executable, "-m", "zapproof.mcp_server"],
                input="\n".join(json.dumps(r) for r in requests),
                capture_output=True, text=True, env=env,
                cwd=os.path.join(os.path.dirname(__file__), ".."), timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            responses = [json.loads(line) for line in proc.stdout.splitlines()]
            self.assertEqual(len(responses), 5)
            verify_payload = json.loads(
                responses[3]["result"]["content"][0]["text"])
            self.assertTrue(verify_payload["ok"], verify_payload)
            self.assertTrue(responses[4]["result"]["isError"])

    def test_stdin_linha_gigante_recusada(self):
        env = dict(os.environ)
        proc = subprocess.run(
            [sys.executable, "-m", "zapproof.mcp_server"],
            input="x" * 1_100_000 + "\n" + json.dumps(
                {"jsonrpc": "2.0", "id": 9, "method": "tools/list"}) + "\n",
            capture_output=True, text=True, env=env,
            cwd=os.path.join(os.path.dirname(__file__), ".."), timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(responses), 2)
        self.assertIn("error", responses[0])
        self.assertEqual(responses[1]["id"], 9)

    def test_stdin_teto_de_linha_sem_off_by_one(self):
        # N6: linha de MAX_LINE_BYTES + 1 sem \n no EOF é recusada;
        # linha válida com exatamente MAX_LINE_BYTES é aceita.
        from zapproof.core import MAX_LINE_BYTES
        root = os.path.join(os.path.dirname(__file__), "..")
        proc = subprocess.run(
            [sys.executable, "-m", "zapproof.mcp_server"],
            input="x" * (MAX_LINE_BYTES + 1),
            capture_output=True, text=True, env=dict(os.environ),
            cwd=root, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(responses), 1)
        self.assertIn("error", responses[0])

        request = json.dumps({"jsonrpc": "2.0", "id": 7,
                              "method": "tools/list"})
        padded = request + " " * (MAX_LINE_BYTES - len(request))
        self.assertEqual(len(padded), MAX_LINE_BYTES)
        proc = subprocess.run(
            [sys.executable, "-m", "zapproof.mcp_server"],
            input=padded + "\n",
            capture_output=True, text=True, env=dict(os.environ),
            cwd=root, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["id"], 7)


class TestCLI(unittest.TestCase):
    def run_cli(self, args, env, cwd):
        return subprocess.run([sys.executable, "-m", "zapproof.cli", *args],
                              capture_output=True, text=True, env=env,
                              cwd=cwd, timeout=30)

    def test_keygen_demo_e_verify_chain(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with tempfile.TemporaryDirectory() as tmp:
            priv = os.path.join(tmp, "priv.key")
            pub = os.path.join(tmp, "pub.key")
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith("ZAPPROOF_")}
            kg = self.run_cli(["keygen", "--private-key-file", priv,
                               "--public-key-file", pub], env, root)
            self.assertEqual(kg.returncode, 0, kg.stderr)
            self.assertEqual(oct(os.stat(priv).st_mode)[-3:], "600")
            with open(pub, encoding="utf-8") as fh:
                public_hex = fh.read().strip()
            self.assertEqual(len(public_hex), 64)
            # keygen não sobrescreve sem --force
            again = self.run_cli(["keygen", "--private-key-file", priv,
                                  "--public-key-file", pub], env, root)
            self.assertEqual(again.returncode, 2)

            path = os.path.join(tmp, "receipts.jsonl")
            demo = self.run_cli(["demo", "--out", path], env, root)
            self.assertEqual(demo.returncode, 0, demo.stderr)
            demo_public = [line.split("=", 1)[1] for line in
                           demo.stdout.splitlines()
                           if line.startswith("ZAPPROOF_PUBLIC_KEY=")][0]
            ok = self.run_cli(["verify-chain", path, "--public-key", demo_public],
                              env, root)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            # sem chave pública: falha fechado
            sem_chave = self.run_cli(["verify-chain", path], env, root)
            self.assertEqual(sem_chave.returncode, 2)
            # adulteração falha
            with open(path, encoding="utf-8") as fh:
                text = fh.read().replace("19990", "19991", 1)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            bad = self.run_cli(["verify-chain", path, "--public-key", demo_public],
                               env, root)
            self.assertEqual(bad.returncode, 1)
            self.assertIn("FALHOU", bad.stdout)


if __name__ == "__main__":
    unittest.main()
