# Contribuindo com o ORI SIEM

Obrigado por ajudar a construir uma plataforma de segurança aberta, operacional e acessível.

## Antes de começar

1. Leia o [README](README.md), a [arquitetura](docs/arquitetura.md) e o [Código de Conduta](CODE_OF_CONDUCT.md).
2. Procure issues existentes antes de abrir uma nova.
3. Para mudanças grandes, abra uma issue de proposta e aguarde alinhamento.
4. Nunca inclua segredos, dados pessoais, logs reais de clientes ou código proprietário.

## Ambiente de desenvolvimento

Requisitos: Python 3.11+ e, para verificar o dashboard, Node.js.

```bash
git clone https://github.com/orisiem/orisiem.git
cd orisiem
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
node --check frontend/dashboard/app.js
```

O núcleo usa a biblioteca padrão do Python e uma única dependência externa, PyYAML 6.x (declarada em `pyproject.toml` e `requirements.txt`). Novas dependências precisam de justificativa, licença compatível e avaliação de segurança.

## Fluxo de contribuição

1. Crie um fork e uma branch descritiva, por exemplo `feat/parser-cef` ou `fix/cti-expiracao`.
2. Faça mudanças pequenas e focadas.
3. Adicione ou atualize testes.
4. Atualize documentação e `CHANGELOG.md` quando o comportamento mudar.
5. Rode a suíte completa.
6. Abra pull request usando o template e explique impacto, testes e riscos.

## Padrões

- Código e documentação preferencialmente em português; nomes técnicos consagrados podem permanecer em inglês.
- Funções pequenas, nomes claros e tratamento explícito de erros.
- Entrada externa é hostil: valide tamanho, tipo, encoding e conteúdo.
- Sem `eval`, shell implícito ou desserialização insegura.
- Ações destrutivas: dry-run por padrão, aprovação humana, auditoria e rollback.
- Fixtures somente sintéticas: IPs de documentação, domínios `.invalid`, usuários fictícios e CVEs fictícios.
- Regras e playbooks devem explicar objetivo, fonte, falso positivo esperado e ação recomendada.
- Conectores de feeds devem respeitar licença, termos, rate limit, TTL e proveniência.

## Testes

```bash
python3 -m unittest discover -s tests -v
node --check frontend/dashboard/app.js
```

Correção de bug deve incluir teste de regressão. Nova funcionalidade deve incluir testes de sucesso, erro, limite e entrada maliciosa quando aplicável.

## Commits

Use mensagens claras, por exemplo:

```text
feat(ingest): adiciona parser CEF
fix(cti): corrige expiração de IOC
docs(dashboard): documenta atalhos de teclado
test(vuln): cobre score KEV/EPSS
```

## Licença das contribuições

Ao contribuir, você concorda que sua contribuição será distribuída sob a licença Apache-2.0 do projeto e declara ter direito de submetê-la.

Não copie código, regras, textos ou dados proprietários/de terceiros.
Nova dependência, componente ou feed exige licença SPDX/termos verificados
na fonte (incluindo uso comercial), pin de versão e registro em
`docs/supply-chain-licencas.md` (e no `NOTICE`, se houver atribuição).
