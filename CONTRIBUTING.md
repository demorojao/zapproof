# Contribuindo com o ZapProof

1. Faça fork e clone: `git clone https://github.com/demorojao/zapproof`
2. Instale em modo editável: `pip install -e .`
3. Rode os testes antes e depois da mudança:
   `python3 -m unittest discover -s tests -v`
4. Mudança no formato do recibo exige atualizar
   `schema/zapproof-v0.1.json`, os testes e o `CHANGELOG.md` juntos.
5. Sem dependências novas sem discussão prévia em issue: a v0.1 roda só
   com a biblioteca padrão do Python, de propósito.
6. Nunca commite `receipts.jsonl`, chave privada, pepper ou dado de cliente.

Issues e ideias são bem-vindas, principalmente de quem opera agente de
vendas no WhatsApp e sabe onde a prova faz falta na prática.
