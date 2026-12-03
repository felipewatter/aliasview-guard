# AliasView Guard

**Controle offline de mudanças DNS: contratos de resolução, dependências CNAME, separação de visões e regressões de segurança.**

[![CI](https://github.com/felipewatter/aliasview-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/aliasview-guard/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/felipewatter/aliasview-guard)](https://github.com/felipewatter/aliasview-guard/releases) [![MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE) [![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](pyproject.toml)

Autor: [Felipe Watter](https://github.com/felipewatter) · [English](README.en.md) · [Arquitetura](docs/ARCHITECTURE.md) · [Esquema](docs/SCHEMA.md) · [Runbook](docs/OPERATIONS.md) · [Ameaças](docs/THREAT_MODEL.md) · [Validação](docs/VALIDATION.md)

> Experimental, sem auditoria independente. Não consulta DNS, não faz descoberta de ativos, não valida assinaturas DNSSEC, não comprova possibilidade de takeover, não testa conectividade e não altera zonas. Recebe evidências JSON normalizadas e previamente coletadas de forma autorizada. Um resultado aprovado vale apenas para as premissas, o recorte de nomes e a política fornecida.

## 1. Problema

Mudanças em DNS podem redirecionar serviços para terceiros, misturar respostas de uma rede interna com uma externa, remover uma família IP ou deixar uma cadeia CNAME sem destino. Um registro individual sintaticamente correto não garante que sua cadeia de resolução respeite os controles de segurança. Uma resposta negativa observada não é a mesma coisa que um nome ausente da coleta.

O AliasView Guard serve como etapa de revisão antes de aplicar mudanças DNS: modela relações entre nomes em cada visão, acompanha a cadeia de aliases sem executar consultas, avalia contratos definidos independentemente e compara a configuração candidata com uma baseline. Útil a NOC, SRE, administradores de DNS, equipes de desenvolvimento e segurança em ambientes split-horizon e migrações de endpoints.

## 2. Diferenciais

- Contratos por nome e visão, com expectativa `resolve`, `nxdomain` ou `nodata`; ausência da coleta e evidência indeterminada não são confundidas com resposta negativa.
- Encadeamento CNAME com detecção de ciclos e limite de hops, inclusive dependências intermediárias. Verificação por fronteira de label, não por comparação ingênua de sufixos.
- Todos os endereços terminais devem pertencer a CIDRs aprovados; suporte IPv4/IPv6 e exigência de famílias por contrato.
- Estado DNSSEC informado por evidência confiável: `bogus` sempre gera achado; `require_dnssec` exige `secure` em cada nó percorrido, inclusive terminal negativo. O aplicativo não valida RRSIG, DS, DNSKEY nem provas NSEC/NSEC3.
- Contratos explícitos de separação entre pares de visões: interseção dos endereços terminais não permitida, ou separação não verificada se uma visão não resolve. Não prova isolamento de rede, roteamento, ACL ou identidade do serviço.
- Comparação de fingerprints e mudanças da cadeia, estado e endereços; opção `review_change` bloqueia mudanças ainda que permaneçam dentro da política, até revisão externa. Sem mecanismo implícito de aprovação.
- Atualidade e diferença temporal entre visões, limites de leitura, cardinalidade e geração de relatório. Entradas inválidas e estouro de orçamento resultam em saída 2.
- Relatórios JSON, texto e SARIF 2.1.0; determinismo, zero dependências de execução, nenhuma conexão de rede.

## 3. Instalação

Python 3.11, 3.12 ou 3.13. A versão publicada pode ser instalada pelo wheel disponível nas releases do GitHub. Não há publicação automática no PyPI.

```bash
git clone https://github.com/felipewatter/aliasview-guard.git
cd aliasview-guard
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install .
aliasview --version
```

Alternativamente, execute `python -m aliasview_guard` após instalar. Dependências de build são distintas de dependências de runtime. Em um ambiente isolado, use wheel previamente verificado e `python -m pip install --no-index --no-deps CAMINHO_DO_WHEEL`.

## 4. Demonstração reproduzível

Datas e domínios dos exemplos são sintéticos, com `.example`, IPv4 TEST-NET, IPv6 de documentação e IP privado. O relógio é explícito para reproduzir o teste; em operação use o UTC atual confiável.

```bash
aliasview audit --policy examples/policy.json --snapshot examples/baseline.json --as-of 2026-12-03T13:00:00Z
aliasview audit --policy examples/policy.json --snapshot examples/candidate.json --as-of 2026-12-03T13:00:00Z
aliasview compare --policy examples/policy.json --baseline examples/baseline.json --snapshot examples/candidate.json --as-of 2026-12-03T13:00:00Z --format json
```

| Cenário | Achados | Exit |
|---|---:|---:|
| Baseline saudável | 0 | 0 |
| Auditoria absoluta candidata | 10 | 1 |
| Comparação candidata | 14 | 1 |

A candidata introduz um ciclo CNAME, endereço privado na visão pública em desacordo com o contrato, coincidência entre endereços públicos e privados, perda de IPv6, estado DNSSEC bogus, ausência de evidência de um destino e resolução de nome que deveria retornar NXDOMAIN. A comparação também sinaliza quatro identidades de resolução alteradas. A ferramenta não declara exploração ou takeover.

## 5. Como modelar os dados

Um contrato é a expectativa independente, por exemplo:

```json
{
  "id": "public-web",
  "view": "public",
  "name": "web.example.",
  "expectation": "resolve",
  "allowed_target_suffixes": ["edge.example."],
  "allowed_networks": ["192.0.2.0/24", "2001:db8::/32"],
  "required_families": [4, 6],
  "require_dnssec": true,
  "max_hops": 8,
  "review_change": true
}
```

A coleta fornece uma visão com `id`, `observed_at` e `nodes`. Cada nó descreve exatamente um nome:

```json
{
  "name": "web.example.",
  "kind": "alias",
  "dnssec": "secure",
  "target": "web.edge.example.",
  "addresses": []
}
```

Um nó `address` deve ter `target: null` e lista não vazia de IPs observados. Um nó `nxdomain`, `nodata` ou `indeterminate` tem `target: null` e lista vazia. O coletor precisa preservar todas as relações relevantes e as respostas A/AAAA; NODATA aqui significa ausência de ambos os tipos de endereço no recorte normalizado, não ausência de qualquer RR. O projeto não interpreta pacotes DNS, arquivos de zona ou respostas parciais por si só.

`allowed_target_suffixes: []` proíbe aliases, não libera qualquer destino. O sufixo inclui o próprio nome e seus descendentes por fronteira de label. Todos os destinos de cada aresta são avaliados. Redes permitidas são explícitas; não há inferência automática de IP público/privado nem uso de classificação que dependa da versão Python. Veja [esquema completo](docs/SCHEMA.md).

## 6. Regras de segurança

| ID | Severidade | Significado |
|---|---|---|
| AVG001 | Alta | Nó ou visão ausente / resultado indeterminado |
| AVG002 | Crítica | Ciclo ou limite de hops excedido |
| AVG003 | Crítica | Resultado observado diverge da expectativa |
| AVG004 | Crítica | Destino CNAME fora dos sufixos aprovados |
| AVG005 | Crítica | Endereço fora dos CIDRs permitidos |
| AVG006 | Alta | Família exigida ausente em resposta terminal com endereços |
| AVG007 | Crítica | DNSSEC bogus ou exigência secure não satisfeita |
| AVG008 | Crítica | Interseção de IPs entre visões separadas, ou separação não verificada |
| AVG009 | Alta | Identidade de resolução alterada em contrato que exige revisão |

Um achado representa uma condição do modelo; múltiplos achados podem ter a mesma causa. `AVG009` só aparece em compare. Identidade de resolução inclui caminho, alvos, estado DNSSEC, resultado e endereços ordenados. O horário do snapshot não integra a identidade; só controla atualidade.

## 7. Integração DevSecOps

```bash
aliasview compare --policy examples/policy.json --baseline examples/baseline.json --snapshot examples/candidate.json --as-of 2026-12-03T13:00:00Z --format sarif > report.sarif
```

| Exit | Interpretação |
|---:|---|
| 0 | Nenhum achado no limiar selecionado; não constitui garantia |
| 1 | Achado no limiar selecionado: bloquear alteração |
| 2 | Evidência inválida ou análise incompleta: bloquear alteração |

Padrão `--fail-on high`; `critical` aceita achados high, `none` é diagnóstico e não deve ser usado como aprovação. `compare` detecta novos fingerprints e mudanças revisáveis, mas **não bloqueia automaticamente riscos preexistentes iguais**. Execute `audit` na candidata junto com `compare` para política absoluta. Não use `|| true` em gates. O SARIF não inventa localização de código e pode exigir adaptação para plataformas que exigem localizações.

Proteja a política e a baseline de quem altera a candidata. O operador deve obter snapshots de fonte confiável, com autorização, dentro da janela válida. Não use a data histórica de demonstração em produção. Relatórios podem conter nomes internos e IPs; restrinja acesso e retenção.

## 8. Arquitetura e limites

```text
policy.json + snapshot.json (+ baseline.json)
           | strict input validation + freshness
           v
     per-view alias graph traversal
           | contracts / address families / DNSSEC evidence
           v
     cross-view separation + regression diff
           | bounded findings / deterministic fingerprints
           v
     text | JSON | SARIF -> exit 0 / 1 / 2
```

| Limite | Valor |
|---|---:|
| Bytes por entrada | 8 MiB |
| Visões por snapshot | 32 |
| Nós totais por snapshot | 20.000 |
| Contratos e pares de separação | 2.000 cada |
| IPs por nó / regras de rede ou sufixo por contrato | 32 cada |
| Hops por contrato | 64 |
| Nós visitados + endereços retornados por avaliação | 20.000 |
| Achados por avaliação ou comparação | 10.000 |

Sem resolução de wildcards, DNAME, delegações, caches, TTLs, DNS sobre HTTPS, SVCB/HTTPS, MX ou registros TXT. Somente hostnames ASCII canônicos absolutos; IDNs devem vir em A-label normalizado pelo coletor. Sem interpretação de DNSSEC criptográfico. Não é resolvedor, scanner de subdomain takeover, sistema de descoberta ou firewall. Uma coincidência de IP não prova vazamento; uma ausência de coincidência não prova isolamento. Veja [modelo de ameaças](docs/THREAT_MODEL.md).

## 9. Testes, desenvolvimento e publicação

```bash
python -m pip install .
python -m unittest discover -s tests -v
python -m compileall -q src tests scripts
```

A suíte local passou 84 testes em Linux/Python 3.13.5, com 99% de cobertura combinada de linhas e ramificações (coverage.py, arredondada), incluindo 500 caminhadas de grafo geradas deterministicamente contra uma implementação de referência. A CI repete a suíte e instala wheel isolado em nove combinações de Python 3.11–3.13, Ubuntu, Windows e macOS. O job de release somente roda após a matriz aprovada no push à main, confere a versão e o commit, constrói wheel e sdist, verifica conteúdo e SHA-256, e recusa reaproveitamento de tags existentes. Consulte os resultados reais no GitHub Actions após publicação. Não há garantia de build reproduzível bit a bit.

## 10. Referências

- [RFC 1034 — DNS concepts and facilities](https://www.rfc-editor.org/rfc/rfc1034)
- [RFC 2181 — Clarifications to the DNS Specification](https://www.rfc-editor.org/rfc/rfc2181)
- [RFC 2308 — Negative Caching of DNS Queries](https://www.rfc-editor.org/rfc/rfc2308)
- [RFC 9520 — Negative Caching of DNS Resolution Failures](https://www.rfc-editor.org/rfc/rfc9520)
- [DNSControl](https://github.com/DNSControl/dnscontrol), [octoDNS](https://github.com/octodns/octodns), [DNSViz](https://github.com/dnsviz/dnsviz) e [STARS](https://github.com/Macmod/STARS), ferramentas complementares, não dependências.

Contribuições: [CONTRIBUTING](CONTRIBUTING.md). Vulnerabilidades: [SECURITY](SECURITY.md). Licença: [MIT](LICENSE).
