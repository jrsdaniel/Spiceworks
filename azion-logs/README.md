# azion-logs: leitura automatizada dos Real-Time Events da Azion

CLI em Python (sem dependências) que consulta a API GraphQL de eventos da Azion. Ela faz o mesmo que a tela **Real-Time Events → Add filter** (todos os campos e operadores), só que por script, e **cruza IP, Request ID, Host, URI e Edge Application** para mostrar qual regra está bloqueando: WAF, rate limit, firewall/network list, erro de origem.

## Analisador offline (sem API): `analisador.html`

Se a API não devolver dados, use só o analisador. É **um único arquivo HTML**: não precisa de Python, token nem internet.

1. Baixe `analisador.html` e abra com dois cliques (Chrome/Firefox).
2. No console da Azion (Real-Time Events), exporte os eventos em **CSV ou JSON**. Inclua, se possível, os campos
   `requestId, ts, host, status, remoteAddress, upstreamAddr, upstreamStatus, upstreamCacheStatus, configurationId,
   wafMatch, wafBlock, wafLearning, wafAttackFamily, requestUri, requestMethod`.
3. Arraste os arquivos para a página. Pode juntar vários (HTTP Requests + Bot Manager + Functions): eles são cruzados pelo Request ID.

Para cada requisição ele mostra: **Request ID, Timestamp, Host, Status, IP de origem, Origin da aplicação (upstreamAddr),
onde a conexão encerrou (Azion ou Origin)** e a regra/motivo (regra WAF com zona e valor, Rate limit, Firewall/Network List,
Bot Manager, cache, redirect, erro do origin). Clique numa linha para ver a análise completa e todos os campos.
Filtros, rankings (IP, host, origin, regra, IP×Host×Regra) e exportação da análise em CSV.
Nada é enviado para fora do seu computador.

**Stacktrace (regras executadas):** a exportação CSV do console não traz `stacktrace`, `bytesSent` nem geolocalização.
Abra a requisição em *More Details*, copie o painel inteiro e cole em "Colar More Details" no analisador.
Ele liga os dados pelo `requestId` e mostra as regras por fase (Firewall, Rules Engine request/response).

Como ele decide onde a conexão encerrou:
- **Azion**: WAF bloqueou, Bot Manager bloqueou, 429, 444, 403 sem upstream, cache HIT/STALE, redirect do Rules Engine, Edge Function, ou sem `upstreamAddr`.
- **Origin**: existe `upstreamAddr`; o `upstreamStatus` diz o que o origin respondeu (sem status = timeout/falha de conexão).
- **Indeterminado**: o arquivo não tem a coluna `upstreamAddr`.

## Instalação (sem precisar de git)

Você precisa só do **Python 3.8+** e destes dois arquivos na mesma pasta: `azion_logs.py` e `dashboard.html`.

- **Pelo navegador:** na página do repositório no GitHub, clique em **Code → Download ZIP**, extraia e entre na pasta `azion-logs`.
- **Ou baixe só os dois arquivos** (abra cada um no GitHub → botão **Download raw file**).

No Windows, instale o Python em python.org (marque *Add python.exe to PATH*) e use `python` em vez de `python3`.

## Configuração

```bash
export AZION_TOKEN="seu_personal_token"   # Console → Account menu → Personal Tokens
# opcional, se a sua conta usar outro endpoint:
export AZION_GRAPHQL_URL="https://api.azion.com/v4/events/graphql"
```

Por padrão, a ferramenta tenta `https://api.azion.com/v4/events/graphql` e, se não der certo, `https://api.azionapi.net/events/graphql`.
Os horários são em **UTC**. `-s/--since` aceita `15m`, `2h`, `7d` ou uma data ISO.

## 0. Diagnóstico (rode primeiro, e sempre que vier vazio)

```bash
python3 azion_logs.py doctor --host share.linx.com.br --client-id SEU_CLIENT_ID
```

O `doctor` testa **os dois endpoints da Azion** (o novo `api.azion.com/v4`, com `workloadEvents`, e o antigo `api.azionapi.net`, com `httpEvents`) em várias janelas de tempo e escolhe o que tem eventos. Depois descobre o **formato e o fuso de data**, mede o **limite de campos por consulta** e salva tudo em `~/.cache/azion_logs/config.json`; todos os comandos passam a usar esses ajustes. Por fim mostra os hosts mais frequentes e verifica se o host informado existe, pelo nome exato e por parte dele.

**Contas "API v3"** (veja em *Account Settings*) precisam do cabeçalho `Accept: application/json; version=3`, o mesmo que o console envia. Sem ele, a API responde normalmente, mas vazio. O `doctor` testa com e sem a versão e salva a que trouxer dados (para forçar: `export AZION_API_VERSION=3`).

O **Client ID** fica no console, em *menu da conta → Account Settings*. Se o seu usuário enxerga mais de uma conta, a API pode devolver vazio sem ele. O `doctor` salva o Client ID e os outros comandos passam a filtrar por ele (também dá para usar `export AZION_CLIENT_ID=...`).

Se nenhum endpoint trouxer eventos, descubra o que o console usa: na tela Real-Time Events, abra as ferramentas do navegador (F12) → aba **Rede/Network** → filtre por `graphql` → faça uma consulta no console → veja a URL chamada e o nome do dataset na query.

## 1. Descobrir campos e operadores (lidos da própria API)

O nome do dataset de requisições HTTP muda conforme a versão da plataforma: `httpEvents` em contas antigas, `workloadEvents` nas novas. A ferramenta detecta qual existe na sua conta. Para forçar um, use `export AZION_HTTP_DATASET=nome`.

```bash
python3 azion_logs.py schema               # todos os datasets
python3 azion_logs.py schema http          # dataset HTTP da conta (detectado sozinho)
python3 azion_logs.py schema --json > schema.json
```

Os campos e operadores vêm da introspection do GraphQL da sua conta, guardada em cache por 24 h em `~/.cache/azion_logs`. Quando a Azion acrescenta um campo, ele já aparece aqui. Os filtros também são validados contra esse schema antes do envio.

## 2. Consulta livre

Formato da condição: `"<campo> <operador> <valor>"`

| Operador | Exemplo |
|---|---|
| `eq` / `ne` (`=` `!=`) | `"status eq 403"` |
| `in` / `notIn` | `"status in 403,429"` |
| `like` / `ilike` / `notLike` (`%` = coringa) | `"requestUri like %/login%"` |
| `gt` `gte` `lt` `lte` (`>` `>=` `<` `<=`) | `"requestTime gte 2"` |
| `range` | `"status range 400..499"` |
| `isNull` | `"wafMatch isnull false"` |

```bash
# AND: repita -w
python3 azion_logs.py query -s 30m -w "status eq 403" -w "host like %fiscalflow%"
# OR: repita --any
python3 azion_logs.py query -s 2h --any "status eq 429" --any "wafBlock eq 1" -f csv -o bloqueios.csv
# outros datasets e campos específicos
python3 azion_logs.py query -d edgeFunctionsEvents -s 1h --fields ts,requestId,functionId
```

Formatos de saída: `table` (padrão), `json`, `jsonl`, `csv`. Use `-v` para ver a query GraphQL enviada.
A paginação é automática por janela de tempo, até `--max` eventos.

## 3. Rastrear um IP, Request ID, Host ou URI

```bash
python3 azion_logs.py trace --request-id 246476cb25a7199c314...
python3 azion_logs.py trace --ip 200.248.78.99 -s 24h
python3 azion_logs.py trace --host api-evo.fiscalflow.com.br --uri /client/CheckClient -s 6h
```

O comando procura em **todos os datasets** que aceitam aquele filtro: HTTP, Functions, Cache e outros. Ele mostra um resumo (IPs, hosts, status, Edge Apps, regras WAF) e, para cada evento, a categoria do bloqueio e o motivo. Com `--request-id`, mostra todos os campos e o detalhe do `wafMatch` (regra, zona e valor).

## 4. Relatório de bloqueios: quem está bloqueando e por quê

```bash
python3 azion_logs.py blocks -s 6h -o relatorio.md --csv bloqueios.csv --raw brutos.jsonl
python3 azion_logs.py blocks -s 24h --host api-evo.fiscalflow.com.br
python3 azion_logs.py blocks -i brutos.jsonl            # reanalisar offline, sem API
```

O relatório tem 10 seções: categorias de bloqueio, **regras WAF que mais disparam** (com hosts, quantidade de IPs e exemplo de match), IPs mais bloqueados, **cruzamento IP × Host × Regra**, hosts, URIs, Edge Applications, país/ASN, user-agents e uma amostra de Request IDs para usar no `trace`.

Como cada evento é classificado:

| Categoria | Critério |
|---|---|
| WAF - bloqueado | `wafBlock=1` ou `wafTotalBlocked>0` (regras extraídas de `wafMatch`) |
| WAF - learning (bloquearia) | `wafLearning=1` com match (modo aprendizado) |
| Rate limit (429) | status 429 |
| Firewall - Drop (444) | status 444 |
| 403 sem WAF | 403 sem match de WAF → Firewall Rules Engine (Deny), Network List, geobloqueio |
| Erro de origem / edge (5xx) | 5xx com ou sem `upstreamStatus` |
| Bot Manager - <ação> | evento em `botProtectionEvents` com o mesmo Request ID e ação diferente de allow/monitor |

> O motivo também mostra `firewallFail` e `originalStatus` quando vêm preenchidos.

> Dica: uma regra WAF que dispara para **muitos IPs diferentes** em hosts legítimos costuma ser falso positivo, e vale avaliar uma exceção para regra + path. Poucos IPs costuma indicar ataque real.

## 5. Acompanhar em tempo real

```bash
python3 azion_logs.py tail --blocks-only                 # só bloqueios, a cada 15 s
python3 azion_logs.py tail -w "host eq www.site.com" -f jsonl >> eventos.jsonl
```

## 6. Dashboard no navegador

```bash
python3 azion_logs.py dashboard                 # abre http://127.0.0.1:8080
python3 azion_logs.py dashboard --port 9000
python3 azion_logs.py dashboard -i brutos.jsonl # sem API: analisa um arquivo salvo
```

O comando sobe um servidor **local** (só em 127.0.0.1). O token fica nele, nunca na página: o navegador conversa apenas com o script, e o script conversa com a Azion.

Na tela:
- **Filtros:** período (ou datas em UTC), host, IP, trecho de URI, status, Request ID, "só bloqueios" ou "todos", e filtros avançados com qualquer campo e operador (AND e OR).
- **Cartões** por categoria de bloqueio. Clique para filtrar.
- **Gráfico** de bloqueios ao longo do tempo, empilhado por categoria. Tem tooltip, a legenda liga e desliga categorias, e há uma visão em tabela.
- **Regras WAF** com família, exemplo de match (regra, zona, valor), hosts, IPs únicos, URI mais comum e um Request ID de exemplo.
- **Rankings** de IP, host, IP × Host × Regra, URI, Edge App, país/ASN, user-agent e status. **Clique em qualquer linha** para filtrar o dashboard inteiro; os filtros aparecem como etiquetas removíveis.
- **Tabela de eventos** com busca e botão **Exportar CSV** (com o filtro atual).
- **Detalhe do Request ID:** clique no ID para ver o veredito (o que bloqueou e por quê), o WAF match, todos os campos e o mesmo Request ID nos outros datasets (Functions etc.). Também dá para **rastrear tudo do IP nas últimas 24 h**, inclusive as requisições que não foram bloqueadas.
- Tema escuro ou claro e atualização automática a cada 30 s.

## Automação (cron)

```cron
0 * * * * AZION_TOKEN=xxx python3 /opt/azion-logs/azion_logs.py blocks -s 1h -o /var/log/azion/bloqueios-$(date +\%Y\%m\%d\%H).md --csv /var/log/azion/bloqueios-$(date +\%Y\%m\%d\%H).csv
```

## Observações

- Se a introspection estiver desativada na sua conta, use `--no-introspection`. A ferramenta passa a usar os campos que aparecem no console, mas não consegue validar os filtros antes do envio.
- O formato do `wafMatch` é interpretado de forma tolerante (`{"<regra>", "<zona>", "<valor>"}`). Se os IDs de regra saírem errados, rode `trace --request-id ... --detail` e ajuste `waf_rules()` no código.
- O mapeamento das categorias (429 = rate limit, 403 sem WAF = firewall/network list) é uma heurística baseada nos comportamentos padrão da Azion. Se você configurou status personalizados no firewall, ajuste `classify()`.
