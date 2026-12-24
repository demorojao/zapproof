# Case — ZapProof: recibo verificável para agente de WhatsApp

**Problema:** agente promete preço/desconto/Pix no WhatsApp; depois ninguém
prova o que foi prometido. Log editável não é prova.

**Solução:** recibo por ação, assinado Ed25519, encadeado por hash, com
alçada declarada (desconto máximo, preço mínimo, Pix máximo, allowlist).
Fora da alçada, não emite. Verificação offline só com chave pública.
Telefone protegido por HMAC com pepper + salt (LGPD).

**Evidência reproduzível (2026-12-24):**
- Eval adversarial: **13/13 ataques bloqueados** + 2 controles positivos
  (`python3 scripts/eval_adversarial.py`, resultados em `docs/resultados.json`)
- **51 testes** passando, CI Python 3.10–3.12
- Logs estruturados JSON sem PII (`zapproof/tracing.py`)
- Servidor MCP (`issue_receipt`, `verify_chain`) com confinamento de caminho

**Limites honestos:** loja fictícia, sem cliente real/produção. Prova
integridade do registro, não a conversa nem o pagamento. No MCP a alçada
é declarada pelo chamador: trilha de auditoria, não enforcement contra
agente comprometido (roadmap no README/SECURITY.md).
