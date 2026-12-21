#!/usr/bin/env python3
"""
azion_logs.py - Leitura automatizada dos Real-Time Events da Azion (GraphQL).

Objetivo: rastrear e cruzar IP, Request ID, Host, URI, Edge Application etc.
para descobrir QUAL regra está causando bloqueio (WAF, rate limit, firewall,
network list, erro de origem...).

Somente biblioteca padrão do Python 3.8+. Nada para instalar.

Comandos:
  schema    Lista datasets, campos e operadores (descobertos da própria API).
  query     Consulta genérica: qualquer dataset, qualquer campo/operador.
  trace     Rastreia um IP / Request ID / Host / URI em todos os datasets.
  blocks    Relatório de bloqueios: quem bloqueou, qual regra, quais IPs/hosts.
  tail      Acompanha eventos novos em tempo real (ex.: só bloqueios).
  dashboard Dashboard local no navegador (gráficos, rankings, filtros).

Autenticação: export AZION_TOKEN="seu_personal_token"
Use `python3 azion_logs.py <comando> -h` para ver todas as opções.
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

# --------------------------------------------------------------------------- #
# Configuração
# --------------------------------------------------------------------------- #
DEFAULT_URLS = [
    "https://api.azion.com/v4/events/graphql",
    "https://api.azionapi.net/events/graphql",
]
CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "azion_logs")

# Sufixos de operador do filtro GraphQL da Azion (ordem: mais longo primeiro).
OPERATORS = ["NotIlike", "NotLike", "NotIn", "IsNull", "Ilike", "Range",
             "Like", "Gte", "Lte", "Eq", "Ne", "In", "Gt", "Lt"]
OP_ALIASES = {
    "=": "Eq", "==": "Eq", "!=": "Ne", "<>": "Ne", ">": "Gt", ">=": "Gte",
    "<": "Lt", "<=": "Lte", "~": "Like", "~*": "Ilike", "!~": "NotLike",
    "!~*": "NotIlike", "between": "Range", "is_null": "IsNull", "null": "IsNull",
    "not_in": "NotIn", "notin": "NotIn", "not_like": "NotLike",
}

HTTP_DATASET_CANDIDATES = ["httpEvents", "workloadEvents"]
BOT_DATASET_CANDIDATES = ["botProtectionEvents", "botManagerEvents"]
# Campos de agregação (só válidos com aggregate/groupBy) - nunca pedidos como coluna
AGGREGATE_COLUMNS = {"avg", "count", "max", "min", "sum", "rate"}
# Nome do campo de IP do cliente varia por dataset
IP_FIELDS = ["remoteAddress", "remoteAddr", "clientIp", "clientAddress"]
# Ações do Bot Manager que NÃO são bloqueio
BOT_PASS_ACTIONS = {"", "-", "allow", "allowed", "pass", "monitor", "log", "none", "accept", "continue"}

# Campos confirmados no console (usados se a introspection estiver desligada).
FALLBACK_HTTP_FIELDS = [
    "ts", "configurationId", "host", "requestUri", "requestMethod", "status",
    "httpReferer", "httpUserAgent", "requestId", "requestTime", "scheme",
    "serverAddr", "serverPort", "serverProtocol", "bytesSent", "debugLog",
    "geolocAsn", "geolocCountryName", "geolocRegionName", "proxyStatus",
    "remoteAddress", "remotePort", "requestLength", "sentHttpContentType",
    "wafLearning", "wafMatch", "wafScore", "wafTotalBlocked", "wafTotalProcessed",
]

# Campos usados nos relatórios (só os que existirem no schema são pedidos).
ANALYSIS_FIELDS = [  # em ordem de importância (a API limita a quantidade de campos por consulta)
    "ts", "requestId", "host", "remoteAddress", "status", "requestMethod", "requestUri",
    "wafBlock", "wafMatch", "wafLearning", "wafAttackFamily", "wafAttackAction", "wafScore",
    "wafTotalBlocked", "configurationId", "upstreamStatus", "originalStatus", "firewallFail",
    "geolocCountryName", "geolocAsn", "httpUserAgent", "upstreamAddr", "proxyStatus",
    "requestTime", "upstreamCacheStatus", "scheme", "sslServerName", "httpReferer",
    "geolocRegionName", "remotePort", "upstreamResponseTime", "serverAddr", "sslProtocol",
    "wafEvheaders", "wafTotalProcessed", "solutionId", "debugLog", "stacktrace",
]
BOT_FIELDS = ["ts", "requestId", "host", "remoteAddr", "remoteAddress", "requestMethod", "requestUri", "action",
              "botCategory", "botMode", "classified", "score", "matchedRules", "botCharacteristics",
              "challengeSolved", "httpUserAgent", "geolocCountryName", "asn", "azionFingerprint", "logTag"]

# Colunas padrão para saída em tabela.
TABLE_COLUMNS = ["ts", "remoteAddress", "host", "requestMethod", "requestUri",
                 "status", "wafBlock", "wafMatch", "requestId"]


def log(*a):
    print(*a, file=sys.stderr)


# --------------------------------------------------------------------------- #
# Tempo
# --------------------------------------------------------------------------- #
_REL = re.compile(r"^(\d+)\s*([smhdw])$")


def parse_time(s: str | None, default: dt.datetime) -> dt.datetime:
    """Aceita '15m', '2h', '7d', 'now', ISO ('2026-12-21T13:50:00', com ou sem Z)."""
    if not s or s == "now":
        return default
    m = _REL.match(s.strip())
    if m:
        n, u = int(m.group(1)), m.group(2)
        delta = {"s": dt.timedelta(seconds=n), "m": dt.timedelta(minutes=n),
                 "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n),
                 "w": dt.timedelta(weeks=n)}[u]
        return utcnow() - delta
    s = s.strip().replace(" ", "T")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    t = dt.datetime.fromisoformat(s)
    if t.tzinfo is not None:
        t = t.astimezone(dt.timezone.utc).replace(tzinfo=None)
    return t


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)


def fmt_ts(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S")


# Como a API quer as datas do filtro. Detectado/salvo pelo comando `doctor`.
TS_STYLES = {"iso": "%Y-%m-%dT%H:%M:%S", "isoz": "%Y-%m-%dT%H:%M:%SZ", "space": "%Y-%m-%d %H:%M:%S",
             "isoms": "%Y-%m-%dT%H:%M:%S.000Z"}
API_TS = {"style": "iso", "shift_hours": 0, "max_fields": 30, "url": None, "http_dataset": None, "client_id": None,
          "api_version": None}


def api_ts(t: dt.datetime, shift=True) -> str:
    """Data UTC -> texto no formato/fuso que a API espera."""
    if shift and API_TS.get("shift_hours"):
        t = t + dt.timedelta(hours=API_TS["shift_hours"])
    return t.strftime(TS_STYLES.get(API_TS["style"], TS_STYLES["iso"]))


def config_path() -> str:
    return os.path.join(CACHE_DIR, "config.json")


def load_config():
    try:
        with open(config_path()) as f:
            API_TS.update(json.load(f).get("api_ts", {}))
    except (OSError, ValueError):
        pass
    if os.environ.get("AZION_API_VERSION"):
        API_TS["api_version"] = os.environ["AZION_API_VERSION"]
    if os.environ.get("AZION_CLIENT_ID"):
        API_TS["client_id"] = os.environ["AZION_CLIENT_ID"]
    if os.environ.get("AZION_TS_STYLE"):
        API_TS["style"] = os.environ["AZION_TS_STYLE"]
    if os.environ.get("AZION_TS_SHIFT_HOURS"):
        API_TS["shift_hours"] = float(os.environ["AZION_TS_SHIFT_HOURS"])


def save_config():
    os.makedirs(CACHE_DIR, exist_ok=True)
    with open(config_path(), "w") as f:
        json.dump({"api_ts": API_TS}, f, indent=2)


def parse_event_ts(v) -> dt.datetime | None:
    if not v:
        return None
    try:
        return parse_time(str(v), utcnow())
    except ValueError:
        return None


# --------------------------------------------------------------------------- #
# Cliente GraphQL
# --------------------------------------------------------------------------- #
class GraphQLError(Exception):
    pass


class Client:
    def __init__(self, token: str, url: str | None, timeout: int = 60, verbose=False, version="auto"):
        self.token = token
        # Contas "API v3" precisam de "application/json; version=3" (é o que o console envia)
        self.version = API_TS.get("api_version") if version == "auto" else version
        self.urls = [url] if url else list(DEFAULT_URLS)
        self.timeout = timeout
        self.verbose = verbose
        self.last_headers = {}

    @property
    def mime(self) -> str:
        return f"application/json; version={self.version}" if self.version else "application/json"

    def execute(self, query: str) -> dict:
        if self.verbose:
            log("---- GraphQL ----\n" + query + "\n-----------------")
        body = json.dumps({"query": query}).encode()
        last_err = None
        for url in list(self.urls):
            for attempt in range(5):
                req = urllib.request.Request(url, data=body, method="POST", headers={
                    "Content-Type": self.mime,
                    "Accept": self.mime,
                    "Authorization": f"Token {self.token}",
                    "User-Agent": "azion-logs-cli/1.0",
                })
                try:
                    with urllib.request.urlopen(req, timeout=self.timeout) as r:
                        self.last_headers = {k.lower(): v for k, v in r.headers.items()}
                        payload = json.loads(r.read().decode() or "{}")
                    self.urls = [url]  # fixa a URL que funcionou
                    if payload.get("errors"):
                        msgs = "; ".join(e.get("message", str(e)) for e in payload["errors"])
                        raise GraphQLError(msgs)
                    return payload.get("data") or {}
                except urllib.error.HTTPError as e:
                    txt = e.read().decode(errors="replace")[:500]
                    if e.code in (429, 500, 502, 503, 504):
                        wait = min(60, 2 ** attempt * 2)
                        log(f"[http {e.code}] aguardando {wait}s e tentando de novo...")
                        time.sleep(wait)
                        last_err = f"HTTP {e.code}: {txt}"
                        continue
                    if e.code == 403 and "dataset" in txt.lower():
                        raise GraphQLError(f"HTTP 403: {txt}")
                    if e.code in (401, 403):
                        raise SystemExit(f"Erro de autenticação ({e.code}) em {url}: {txt}\n"
                                         "Verifique AZION_TOKEN (Personal Token com acesso a Real-Time Events).")
                    if e.code == 404:
                        last_err = f"404 em {url}"
                        break  # tenta próxima URL
                    raise GraphQLError(f"HTTP {e.code}: {txt}")
                except urllib.error.URLError as e:
                    last_err = f"{url}: {e.reason}"
                    if attempt < 2:
                        time.sleep(2)
                        continue
                    break
        raise GraphQLError(f"Falha ao chamar a API: {last_err}")


# --------------------------------------------------------------------------- #
# Schema (descoberto via introspection)
# --------------------------------------------------------------------------- #
INTROSPECTION = """
query {
  __schema {
    queryType { name }
    types {
      kind name
      fields { name args { name type { ...T } } type { ...T } }
      inputFields { name type { ...T } }
      enumValues { name }
    }
  }
}
fragment T on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } }
"""


def unwrap(t: dict) -> tuple[str, str, bool]:
    """Retorna (kind_base, nome_base, is_list)."""
    is_list = False
    while t and t.get("kind") in ("NON_NULL", "LIST"):
        if t["kind"] == "LIST":
            is_list = True
        t = t.get("ofType")
    return (t or {}).get("kind"), (t or {}).get("name"), is_list


class Schema:
    def __init__(self, raw: dict | None):
        self.raw = raw
        self.types = {}
        self.datasets = {}
        if raw:
            self._build(raw)

    @property
    def available(self) -> bool:
        return bool(self.datasets)

    def _build(self, raw):
        s = raw["__schema"]
        self.types = {t["name"]: t for t in s["types"]}
        qt = self.types[s["queryType"]["name"]]
        for f in qt.get("fields") or []:
            args = {a["name"]: a for a in f.get("args") or []}
            if "filter" not in args:
                continue
            kind, rname, _ = unwrap(f["type"])
            obj = self.types.get(rname) or {}
            columns = {}
            for c in obj.get("fields") or []:
                ck, cn, cl = unwrap(c["type"])
                if ck in ("SCALAR", "ENUM") and c["name"] not in AGGREGATE_COLUMNS and cn != "AggregateType":
                    columns[c["name"]] = cn + ("[]" if cl else "")
            _, ftype, _ = unwrap(args["filter"]["type"])
            order_enum = None
            if "orderBy" in args:
                _, oname, _ = unwrap(args["orderBy"]["type"])
                order_enum = [e["name"] for e in (self.types.get(oname) or {}).get("enumValues") or []]
            self.datasets[f["name"]] = {
                "columns": columns,
                "filter_type": ftype,
                "args": list(args),
                "order_values": order_enum,
            }

        # Contas v3: o dataset legado httpEvents pode existir sem aparecer no schema.
        # Cria um "espelho" com o formato do workloadEvents (usado só se escolhido pelo doctor).
        if "httpEvents" not in self.datasets and "workloadEvents" in self.datasets:
            self.datasets["httpEvents"] = dict(self.datasets["workloadEvents"], synthetic=True)

    # filtro --------------------------------------------------------------
    def filter_inputs(self, ftype: str) -> dict:
        t = self.types.get(ftype) or {}
        return {i["name"]: i["type"] for i in t.get("inputFields") or []}

    def filter_ops(self, dataset: str) -> dict[str, dict[str, dict]]:
        """{campo: {Operador: tipo_graphql}} + entradas especiais (and/or)."""
        out: dict[str, dict] = collections.defaultdict(dict)
        for name, typ in self.filter_inputs(self.datasets[dataset]["filter_type"]).items():
            if name in ("and", "or", "AND", "OR", "not"):
                out["__logic__"][name] = typ
                continue
            for op in OPERATORS:
                if name.endswith(op) and len(name) > len(op):
                    out[name[: -len(op)]][op] = typ
                    break
            else:
                out[name]["(raw)"] = typ
        return dict(out)

    def to_dict(self):
        return self.raw

    @property
    def http_dataset(self) -> str:
        """Nome do dataset de requisições HTTP nesta conta (mudou entre versões da plataforma)."""
        forced = os.environ.get("AZION_HTTP_DATASET") or API_TS.get("http_dataset")
        if forced and (not self.available or forced in self.datasets):
            return forced
        if not self.available:
            return "httpEvents"
        for name in HTTP_DATASET_CANDIDATES:
            if name in self.datasets and not self.datasets[name].get("synthetic"):
                return name
        want = {"host", "requestUri", "status", "remoteAddress", "requestId", "requestMethod"}
        best = max([d for d in self.datasets if not self.datasets[d].get("synthetic")], key=lambda d: len(want & set(self.datasets[d]["columns"])))
        return best

    def resolve_dataset(self, name: str | None) -> str:
        """None/'http'/'httpEvents' -> dataset HTTP real da conta."""
        if not name or name.lower() in ("http", "httpevents") and name not in self.datasets:
            return self.http_dataset
        return name


def load_schema(client: Client | None, refresh=False, disabled=False) -> Schema:
    if disabled or client is None:
        return Schema(None)
    os.makedirs(CACHE_DIR, exist_ok=True)
    import hashlib
    key = hashlib.sha1(((client.urls[0] if len(client.urls) == 1 else "default") + "|" + str(client.version)).encode()).hexdigest()[:10]
    path = os.path.join(CACHE_DIR, f"schema-{key}.json")
    if not refresh and os.path.exists(path) and time.time() - os.path.getmtime(path) < 86400:
        with open(path) as f:
            return Schema(json.load(f))
    try:
        raw = client.execute(INTROSPECTION)
    except GraphQLError as e:
        log(f"[aviso] introspection indisponível ({e}); usando campos padrão do console.")
        return Schema(None)
    with open(path, "w") as f:
        json.dump(raw, f)
    return Schema(raw)


# --------------------------------------------------------------------------- #
# Construção de filtros
# --------------------------------------------------------------------------- #
def gql_literal(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return "null"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, list):
        return "[" + ", ".join(gql_literal(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(f"{k}: {gql_literal(x)}" for k, x in v.items()) + "}"
    if isinstance(v, Enum):
        return v.name
    return json.dumps(str(v))


class Enum:
    def __init__(self, name):
        self.name = name


def coerce_scalar(raw: str, scalar: str | None):
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    if scalar in ("Int", "Long", "BigInt"):
        return int(raw)
    if scalar == "Float":
        return float(raw)
    if scalar == "Boolean":
        return raw.lower() in ("1", "true", "yes", "sim", "y")
    if scalar is None:  # sem schema: heurística
        if re.fullmatch(r"-?\d+", raw):
            return int(raw)
        if re.fullmatch(r"-?\d+\.\d+", raw):
            return float(raw)
        if raw.lower() in ("true", "false"):
            return raw.lower() == "true"
    return raw


_COND = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_!=<>~*]+)\s*(.*)$", re.S)


def parse_condition(expr: str, schema: Schema, dataset: str) -> tuple[str, object]:
    """'status gte 400' -> ('statusGte', 400). Também aceita 'status >= 400'."""
    m = _COND.match(expr)
    if not m:
        raise SystemExit(f"Condição inválida: {expr!r}. Formato: <campo> <operador> <valor>")
    field, op_raw, value = m.group(1), m.group(2), m.group(3)
    op = OP_ALIASES.get(op_raw.lower())
    if not op:
        op = next((o for o in OPERATORS if o.lower() == op_raw.lower()), None)
    if not op:
        raise SystemExit(f"Operador desconhecido {op_raw!r}. Use: {', '.join(OPERATORS)}")

    gtype = None
    if schema.available:
        ops = schema.filter_ops(dataset)
        if field not in ops:
            close = [f for f in ops if f.lower() == field.lower()]
            if close:
                field = close[0]
            else:
                raise SystemExit(f"Campo {field!r} não é filtrável em {dataset}. "
                                 f"Rode: azion_logs.py schema {dataset}")
        if op not in ops[field]:
            raise SystemExit(f"Operador {op} não existe para {field} em {dataset}. "
                             f"Disponíveis: {', '.join(sorted(ops[field]))}")
        gtype = ops[field][op]

    key = field + op
    if op in ("In", "NotIn"):
        scalar = unwrap(gtype)[1] if gtype else None
        items = [x for x in re.split(r"\s*,\s*", value.strip().strip("[]")) if x != ""]
        return key, [coerce_scalar(x, scalar) for x in items]
    if op == "Range":
        parts = re.split(r"\s*(?:\.\.|,|\s+and\s+|\s+e\s+)\s*", value.strip(), maxsplit=1)
        if len(parts) != 2:
            raise SystemExit(f"Range precisa de dois valores: '{field} range 400..499'")
        names, scalar = ("begin", "end"), None
        if gtype and schema.available:
            rt = schema.types.get(unwrap(gtype)[1]) or {}
            fl = rt.get("inputFields") or []
            if len(fl) >= 2:
                names = (fl[0]["name"], fl[1]["name"])
                scalar = unwrap(fl[0]["type"])[1]
        if scalar is None and field == "ts":
            scalar = "String"
        a, b = (coerce_scalar(p, scalar) for p in parts)
        if field == "ts":
            a, b = api_ts(parse_time(str(a), utcnow())), api_ts(parse_time(str(b), utcnow()))
        return key, {names[0]: a, names[1]: b}
    if op == "IsNull":
        return key, coerce_scalar(value or "true", "Boolean")
    scalar = unwrap(gtype)[1] if gtype else None
    if field == "ts":
        return key, api_ts(parse_time(value.strip().strip("\"'"), utcnow()))
    return key, coerce_scalar(value, scalar)


def range_names(schema: Schema, dataset: str, field: str) -> tuple[str, str]:
    """Nomes dos dois campos do input de Range (normalmente begin/end)."""
    if schema.available and dataset in schema.datasets:
        t = schema.filter_ops(dataset).get(field, {}).get("Range")
        if t:
            fl = (schema.types.get(unwrap(t)[1]) or {}).get("inputFields") or []
            if len(fl) >= 2:
                return fl[0]["name"], fl[1]["name"]
    return "begin", "end"


def build_filter(schema: Schema, dataset: str, begin: dt.datetime, end: dt.datetime,
                 where: list[str], any_of: list[str]) -> list[dict]:
    """Retorna 1+ filtros. Se o schema não suportar 'or', gera um filtro por termo OR."""
    rb, re_ = range_names(schema, dataset, "ts")
    base: dict = {"tsRange": {rb: api_ts(begin), re_: api_ts(end)}}
    cid = API_TS.get("client_id")
    if cid and schema.available and "Eq" in schema.filter_ops(dataset).get("clientId", {}):
        base["clientIdEq"] = cid
    extra_and: dict = {}
    for w in where:
        k, v = parse_condition(w, schema, dataset)
        if k in base:
            extra_and[k] = v
        else:
            base[k] = v
    logic = schema.filter_ops(dataset).get("__logic__", {}) if schema.available else {"and": 1, "or": 1}
    if extra_and:
        if "and" not in logic:
            raise SystemExit("Condição repetida no mesmo campo/operador e a API não suporta 'and'. Use 'in'.")
        base["and"] = extra_and
    if not any_of:
        return [base]
    terms = [parse_condition(a, schema, dataset) for a in any_of]
    keys = [k for k, _ in terms]
    if "or" in logic and len(set(keys)) == len(keys):
        f = dict(base)
        f["or"] = dict(terms)
        return [f]
    # fallback: uma consulta por termo, resultados unidos depois
    out = []
    for k, v in terms:
        f = dict(base)
        f[k] = v
        out.append(f)
    return out


# --------------------------------------------------------------------------- #
# Consulta + paginação
# --------------------------------------------------------------------------- #
def resolve_columns(schema: Schema, dataset: str, wanted: list[str] | None, quiet=False) -> list[str]:
    cols = _resolve_columns(schema, dataset, wanted, quiet)
    skip = set(API_TS.get("skip_fields") or []) if dataset == schema.http_dataset else set()
    return [c for c in cols if c not in skip]


def _resolve_columns(schema: Schema, dataset: str, wanted: list[str] | None, quiet=False) -> list[str]:
    if schema.available:
        cols = schema.datasets[dataset]["columns"]
        if not wanted:
            prio = {c: i for i, c in enumerate(ANALYSIS_FIELDS + BOT_FIELDS)}
            return sorted(cols, key=lambda c: prio.get(c, len(prio)))
        missing = [w for w in wanted if w not in cols]
        if missing and not quiet:
            log(f"[aviso] campos ignorados (não existem em {dataset}): {', '.join(missing)}")
        return [w for w in wanted if w in cols]
    if wanted:
        return wanted
    return FALLBACK_HTTP_FIELDS if dataset == "httpEvents" else ["ts", "requestId"]


_REFUSED = re.compile(r"""(?:query|unknown|invalid|cannot select|not (?:a )?valid)[^"'\n]{0,20}field[s]?\s+["'`]?(\w+)""", re.I)


def refused_fields(msg: str) -> list[str]:
    """Nomes de campos que a API disse não aceitar (ex.: 'Cannot query field "x" on type ...')."""
    return list(dict.fromkeys(_REFUSED.findall(msg or "")))


class _RangeView:
    """Acessa o tsRange como begin/end, independente do nome real dos campos."""
    def __init__(self, d, kb, ke):
        self.d, self.m = d, {"begin": kb, "end": ke}

    def __getitem__(self, k):
        return self.d[self.m[k]]

    def __setitem__(self, k, v):
        self.d[self.m[k]] = v


def fetch(client: Client, schema: Schema, dataset: str, filters: list[dict], columns: list[str],
          max_rows: int, page_size: int, newest_first=True) -> list[dict]:
    if schema.available and dataset not in schema.datasets:
        raise SystemExit(f"Dataset {dataset!r} não existe. Disponíveis: {', '.join(sorted(schema.datasets))}")
    cols = list(columns)
    if "ts" not in cols and (not schema.available or "ts" in schema.datasets[dataset]["columns"]):
        cols.insert(0, "ts")
    order = None
    if schema.available:
        ov = schema.datasets[dataset]["order_values"] or []
        want = "ts_DESC" if newest_first else "ts_ASC"
        order = want if want in ov else None
    else:
        order = "ts_DESC" if newest_first else "ts_ASC"

    seen, rows = set(), []
    for flt in filters:
        flt = json.loads(json.dumps(flt))  # cópia
        got = 0
        while got < max_rows:
            lim = min(page_size, max_rows - got)
            args = [f"limit: {lim}", f"filter: {gql_literal(flt)}"]
            if order:
                args.append(f"orderBy: [{order}]")
            sel = cols[: max(2, int(API_TS.get("max_fields") or 30))]
            q = "query {\n  %s(%s) {\n    %s\n  }\n}" % (dataset, ", ".join(args), "\n    ".join(sel))
            try:
                page = client.execute(q).get(dataset) or []
            except GraphQLError as e:
                msg = str(e)
                if "client id" in msg.lower() and "clientIdEq" in flt:
                    flt.pop("clientIdEq")
                    API_TS["client_id"] = None
                    log("[aviso] a API não aceita filtro por clientId; removido.")
                    continue
                bad = [c for c in refused_fields(msg) if c in sel and c != "ts"]
                if bad and ("field" in msg.lower() or "campo" in msg.lower()):
                    cols = [c for c in cols if c not in bad]
                    log(f"[aviso] campos não aceitos neste dataset, removidos: {', '.join(bad)}")
                    continue
                if "fields" in msg.lower() and "limit" in msg.lower() and len(sel) > 8:
                    API_TS["max_fields"] = max(8, len(sel) - 5)
                    log(f"[aviso] a API limita a quantidade de campos; tentando com {API_TS['max_fields']}.")
                    try:
                        save_config()
                    except OSError:
                        pass
                    continue
                raise
            new = 0
            for r in page:
                key = r.get("requestId") or json.dumps(r, sort_keys=True)
                key = (key, r.get("ts"))
                if key in seen:
                    continue
                seen.add(key)
                rows.append(r)
                new += 1
            got += new
            if len(page) < lim or not order or not page or got >= max_rows:
                break
            # paginação por cursor de tempo (robusta, não depende de offset)
            last = page[-1].get("ts")
            lt = parse_event_ts(last)
            if lt is None:
                break
            rng = flt["tsRange"]
            kb, ke = list(rng)[:2]
            rng = _RangeView(rng, kb, ke)
            if newest_first:
                nxt = api_ts(lt, shift=False)
                if nxt == rng["end"] and new == 0:
                    nxt = api_ts(lt - dt.timedelta(seconds=1), shift=False)
                    log(f"[aviso] mais de {lim} eventos no segundo {last}; parte pode ser pulada. Reduza o filtro ou aumente --page-size.")
                rng["end"] = nxt
            else:
                nxt = api_ts(lt, shift=False)
                if nxt == rng["begin"] and new == 0:
                    nxt = api_ts(lt + dt.timedelta(seconds=1), shift=False)
                rng["begin"] = nxt
            if rng["begin"] >= rng["end"]:
                break
            log(f"  ... {len(rows)} eventos lidos, continuando até {rng['end' if newest_first else 'begin']}")
    if API_TS.get("shift_hours"):  # devolve sempre em UTC
        for r in rows:
            t = parse_event_ts(r.get("ts"))
            if t:
                r["ts"] = fmt_ts(t - dt.timedelta(hours=API_TS.get("shift_hours") or 0))
    rows.sort(key=lambda r: str(r.get("ts", "")), reverse=newest_first)
    return rows[:max_rows] if len(filters) == 1 else rows


# --------------------------------------------------------------------------- #
# Entrada offline (export do console / saída anterior desta ferramenta)
# --------------------------------------------------------------------------- #
def load_file(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        txt = f.read()
    if path.lower().endswith(".csv"):
        return list(csv.DictReader(io.StringIO(txt)))
    txt = txt.strip()
    if txt.startswith("["):
        return json.loads(txt)
    if txt.startswith("{"):
        try:
            obj = json.loads(txt)
            if isinstance(obj, dict):
                data = obj.get("data", obj)
                for v in data.values():
                    if isinstance(v, list):
                        return v
                return [obj]
        except json.JSONDecodeError:
            pass
    return [json.loads(l) for l in txt.splitlines() if l.strip()]


# --------------------------------------------------------------------------- #
# Saída
# --------------------------------------------------------------------------- #
def short(v, n):
    s = "" if v is None else str(v)
    s = s.replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"


def print_table(rows: list[dict], cols: list[str], width=40, out=sys.stdout):
    if not rows:
        print("(nenhum evento)", file=out)
        return
    cols = [c for c in cols if any(c in r for r in rows)] or list(rows[0])
    w = {c: min(width, max(len(c), *(len(short(r.get(c), width)) for r in rows))) for c in cols}
    print("  ".join(c.ljust(w[c]) for c in cols), file=out)
    print("  ".join("-" * w[c] for c in cols), file=out)
    for r in rows:
        print("  ".join(short(r.get(c), width).ljust(w[c]) for c in cols), file=out)


def write_rows(rows: list[dict], fmt: str, cols: list[str], out_path: str | None, width=40):
    out = open(out_path, "w", encoding="utf-8", newline="") if out_path else sys.stdout
    try:
        if fmt == "json":
            json.dump(rows, out, ensure_ascii=False, indent=2)
            out.write("\n")
        elif fmt == "jsonl":
            for r in rows:
                out.write(json.dumps(r, ensure_ascii=False) + "\n")
        elif fmt == "csv":
            keys = cols or sorted({k for r in rows for k in r})
            wr = csv.DictWriter(out, fieldnames=keys, extrasaction="ignore")
            wr.writeheader()
            wr.writerows(rows)
        else:
            print_table(rows, cols, width, out)
    finally:
        if out_path:
            out.close()
            log(f"Salvo em {out_path} ({len(rows)} linhas)")


# --------------------------------------------------------------------------- #
# Classificação de bloqueios
# --------------------------------------------------------------------------- #
def truthy(v) -> bool:
    if v is None:
        return False
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    return s not in ("", "0", "false", "-", "null", "none", "0.0")


def as_int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


_WAF_GROUP = re.compile(r"\{([^{}]*)\}")


def waf_rules(match) -> list[str]:
    """Extrai IDs de regra do campo wafMatch (vários formatos tolerados)."""
    if not truthy(match):
        return []
    s = str(match)
    ids = []
    groups = _WAF_GROUP.findall(s) or [s]
    for g in groups:
        m = re.search(r"\b(\d{2,6})\b", g)
        if m:
            ids.append(m.group(1))
    if not ids:
        ids = re.findall(r"\b\d{3,6}\b", s)
    return list(dict.fromkeys(ids))  # únicos, ordem preservada


def waf_detail(match) -> list[str]:
    """Pares 'regra: zona/valor' legíveis a partir do wafMatch."""
    if not truthy(match):
        return []
    s = str(match)
    groups = _WAF_GROUP.findall(s)
    if not groups:
        return [short(s, 120)]
    return [short(re.sub(r'\s+', ' ', g.replace('"', '').strip()), 120) for g in groups]


def bot_blocking(b: dict) -> bool:
    return str(b.get("action") or "").strip().lower() not in BOT_PASS_ACTIONS


def bot_reason(b: dict) -> str:
    rules = b.get("matchedRules") or []
    if isinstance(rules, str):
        rules = [rules]
    parts = [f"ação {b.get('action')}"]
    for k, lbl in (("botCategory", "categoria"), ("classified", "classificação"), ("score", "score"), ("botMode", "modo")):
        if truthy(b.get(k)):
            parts.append(f"{lbl} {b.get(k)}")
    if rules:
        parts.append("regras " + ", ".join(map(str, rules[:5])))
    return "Bot Manager: " + " · ".join(parts)


def bot_to_row(b: dict) -> dict:
    """Evento do Bot Manager sem evento HTTP correspondente -> linha no formato HTTP."""
    r = {k: b.get(k) for k in ("ts", "requestId", "host", "requestMethod", "requestUri", "httpUserAgent",
                                "geolocCountryName")}
    r["remoteAddress"] = b.get("remoteAddress") or b.get("remoteAddr")
    r["geolocAsn"] = b.get("asn")
    r["_bot"] = b
    return r


def correlate_bots(http_rows: list[dict], bot_rows: list[dict], add_unmatched=True) -> list[dict]:
    """Anexa o evento do Bot Manager (mesmo requestId) ao evento HTTP; bloqueios sem par viram linhas."""
    by_id = {}
    for b in bot_rows:
        if b.get("requestId"):
            prev = by_id.get(b["requestId"])
            if prev is None or (bot_blocking(b) and not bot_blocking(prev)):
                by_id[b["requestId"]] = b
    seen = set()
    for r in http_rows:
        b = by_id.get(r.get("requestId"))
        if b:
            r["_bot"] = b
            seen.add(r.get("requestId"))
    if add_unmatched:
        http_rows = http_rows + [bot_to_row(b) for rid, b in by_id.items() if rid not in seen and bot_blocking(b)]
    return http_rows


def classify(e: dict) -> tuple[str, str]:
    """Retorna (categoria, regra/motivo) para um evento HTTP."""
    status = as_int(e.get("status"))
    rules = waf_rules(e.get("wafMatch"))
    rule_s = ",".join(rules) if rules else "-"
    fam = e.get("wafAttackFamily")
    fam_s = f" [{fam}]" if truthy(fam) else ""
    waf_blocked = truthy(e.get("wafBlock")) or (as_int(e.get("wafTotalBlocked")) or 0) > 0
    extra = ""
    if truthy(e.get("firewallFail")):
        extra += f" · firewallFail={e.get('firewallFail')}"
    ost = as_int(e.get("originalStatus"))
    if ost is not None and status is not None and ost != status:
        extra += f" · originalStatus={ost}"
    if waf_blocked:
        return "WAF - bloqueado", f"regra(s) {rule_s}{fam_s}{extra}"
    bot = e.get("_bot")
    if bot and bot_blocking(bot):
        return f"Bot Manager - {bot.get('action')}", bot_reason(bot) + extra
    if status == 429:
        return "Rate limit (429)", "Firewall: Set Rate Limit / limite por IP ou chave" + extra
    if status == 444:
        return "Firewall - Drop (444)", "Rules Engine do Firewall: Drop" + extra
    if status == 403:
        if rules:
            return "WAF - bloqueado (403 c/ match)", f"regra(s) {rule_s}{fam_s}{extra}"
        return "403 sem WAF (Firewall/Network List/Deny)", "Firewall Rules Engine: Deny / Network List / geo" + extra
    if truthy(e.get("wafLearning")) and rules:
        return "WAF - learning (bloquearia)", f"regra(s) {rule_s}{fam_s}"
    if status is not None and 500 <= status <= 599:
        up = e.get("upstreamStatus")
        if truthy(up) and str(up) not in ("-",):
            return f"Erro de origem ({status})", f"upstreamStatus={up} upstreamAddr={e.get('upstreamAddr','-')}{extra}"
        return f"Erro na edge ({status})", "sem resposta da origem / timeout / Function" + extra
    if status in (400, 401, 405, 406, 413, 414, 431):
        return f"Recusado ({status})", "requisição inválida/autorização/tamanho" + extra
    if rules:
        return "WAF - match sem bloqueio", f"regra(s) {rule_s}{fam_s}"
    return "OK", "-"


BLOCK_STATUS = [403, 429, 444, 400, 401, 405, 406, 413, 414, 431, 500, 502, 503, 504]


# --------------------------------------------------------------------------- #
# Relatório
# --------------------------------------------------------------------------- #
def top(counter: collections.Counter, n: int):
    return counter.most_common(n)


def md_table(headers, rows) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(x).replace("|", "\\|") for x in r) + " |")
    return "\n".join(out)


def build_report(events: list[dict], title: str, n: int = 20, include_ok=False) -> tuple[str, list[dict]]:
    enriched = []
    for e in events:
        cat, why = classify(e)
        if cat == "OK" and not include_ok:
            continue
        r = dict(e)
        r["_categoria"] = cat
        r["_motivo"] = why
        r["_regras_waf"] = ",".join(waf_rules(e.get("wafMatch")))
        enriched.append(r)

    by_cat = collections.Counter(r["_categoria"] for r in enriched)
    by_rule = collections.Counter()
    rule_detail = collections.defaultdict(collections.Counter)
    rule_hosts = collections.defaultdict(set)
    rule_ips = collections.defaultdict(set)
    rule_sample = {}
    for r in enriched:
        for rid in r["_regras_waf"].split(",") if r["_regras_waf"] else []:
            by_rule[rid] += 1
            rule_hosts[rid].add(r.get("host", "-"))
            rule_ips[rid].add(r.get("remoteAddress", "-"))
            for d in waf_detail(r.get("wafMatch")):
                if d.startswith(rid) or rid in d.split()[0:1]:
                    rule_detail[rid][d] += 1
            rule_sample.setdefault(rid, r.get("requestId", "-"))

    by_ip = collections.Counter(r.get("remoteAddress", "-") for r in enriched)
    ip_info = {}
    for r in enriched:
        ip = r.get("remoteAddress", "-")
        d = ip_info.setdefault(ip, {"cats": collections.Counter(), "hosts": set(), "country": r.get("geolocCountryName", ""),
                                    "asn": r.get("geolocAsn", ""), "first": r.get("ts"), "last": r.get("ts"), "rid": r.get("requestId")})
        d["cats"][r["_categoria"]] += 1
        d["hosts"].add(r.get("host", "-"))
        ts = str(r.get("ts", ""))
        d["first"] = min(str(d["first"] or ts), ts)
        d["last"] = max(str(d["last"] or ts), ts)

    by_host = collections.Counter((r.get("host", "-"), r["_categoria"]) for r in enriched)
    by_uri = collections.Counter((r.get("host", "-"), short(r.get("requestUri", "-"), 80), r["_categoria"]) for r in enriched)
    by_cfg = collections.Counter((r.get("configurationId", "-"), r["_categoria"]) for r in enriched)
    by_ua = collections.Counter((short(r.get("httpUserAgent", "-"), 70), r["_categoria"]) for r in enriched)
    by_country = collections.Counter((r.get("geolocCountryName", "-") or "-", r.get("geolocAsn", "-") or "-") for r in enriched)
    ip_rule = collections.Counter()
    for r in enriched:
        key = r["_regras_waf"] or r["_categoria"]
        ip_rule[(r.get("remoteAddress", "-"), r.get("host", "-"), key)] += 1

    L = [f"# {title}", ""]
    L.append(f"Eventos analisados: **{len(events)}** · eventos com bloqueio/erro: **{len(enriched)}**")
    L.append("")
    L.append("## 1. O que está bloqueando (por categoria)")
    L.append(md_table(["Categoria", "Eventos", "%"],
                      [(c, k, f"{100*k/max(1,len(enriched)):.1f}%") for c, k in top(by_cat, 50)]))
    L.append("")
    if by_rule:
        L.append("## 2. Regras WAF que mais disparam")
        L.append(md_table(["Regra", "Eventos", "Hosts", "IPs únicos", "Exemplo de match (zona/valor)", "Request ID exemplo"],
                          [(rid, k, short(", ".join(sorted(rule_hosts[rid])), 60), len(rule_ips[rid]),
                            short(rule_detail[rid].most_common(1)[0][0] if rule_detail[rid] else "-", 70),
                            rule_sample[rid]) for rid, k in top(by_rule, n)]))
        L.append("")
        L.append("> Muitos IPs diferentes e hosts legítimos na mesma regra = forte candidato a **falso positivo** "
                 "(avaliar exceção/allow rule para aquela regra+path). Poucos IPs = provável ataque real.")
        L.append("")
    L.append("## 3. IPs mais bloqueados")
    L.append(md_table(["IP", "Eventos", "Categorias", "Hosts", "País", "ASN", "Primeiro", "Último", "Request ID exemplo"],
                      [(ip, k, short("; ".join(f"{c}={v}" for c, v in ip_info[ip]["cats"].most_common(3)), 70),
                        short(", ".join(sorted(ip_info[ip]["hosts"])), 50), ip_info[ip]["country"], ip_info[ip]["asn"],
                        ip_info[ip]["first"], ip_info[ip]["last"], ip_info[ip]["rid"]) for ip, k in top(by_ip, n)]))
    L.append("")
    L.append("## 4. Cruzamento IP × Host × Regra")
    L.append(md_table(["IP", "Host", "Regra / motivo", "Eventos"],
                      [(ip, h, k, c) for (ip, h, k), c in top(ip_rule, n * 2)]))
    L.append("")
    L.append("## 5. Hosts (sites) afetados")
    L.append(md_table(["Host", "Categoria", "Eventos"], [(h, c, k) for (h, c), k in top(by_host, n * 2)]))
    L.append("")
    L.append("## 6. URIs mais afetadas")
    L.append(md_table(["Host", "URI", "Categoria", "Eventos"], [(h, u, c, k) for (h, u, c), k in top(by_uri, n)]))
    L.append("")
    L.append("## 7. Edge Applications (configurationId)")
    L.append(md_table(["configurationId", "Categoria", "Eventos"], [(a, c, k) for (a, c), k in top(by_cfg, n)]))
    L.append("")
    L.append("## 8. Origem geográfica / ASN")
    L.append(md_table(["País", "ASN", "Eventos"], [(a, b, k) for (a, b), k in top(by_country, n)]))
    L.append("")
    L.append("## 9. User-Agents")
    L.append(md_table(["User-Agent", "Categoria", "Eventos"], [(a, c, k) for (a, c), k in top(by_ua, n)]))
    L.append("")
    L.append("## 10. Amostra de eventos (mais recentes)")
    L.append(md_table(["ts", "IP", "Host", "Método", "URI", "Status", "Categoria", "Motivo", "Request ID"],
                      [(r.get("ts"), r.get("remoteAddress"), r.get("host"), r.get("requestMethod"),
                        short(r.get("requestUri"), 60), r.get("status"), r["_categoria"], short(r["_motivo"], 60),
                        r.get("requestId")) for r in enriched[: n * 2]]))
    L.append("")
    L.append("Para ver um evento completo: `azion_logs.py trace --request-id <ID>`  ·  "
             "para seguir um IP: `azion_logs.py trace --ip <IP>`")
    return "\n".join(L) + "\n", enriched


# --------------------------------------------------------------------------- #
# Comandos
# --------------------------------------------------------------------------- #
def get_client(args) -> Client:
    token = args.token or os.environ.get("AZION_TOKEN") or os.environ.get("AZION_PERSONAL_TOKEN")
    if not token:
        raise SystemExit("Defina AZION_TOKEN (Personal Token da Azion) ou use --token.")
    return Client(token, args.url or os.environ.get("AZION_GRAPHQL_URL") or API_TS.get("url"), verbose=args.verbose)


def time_window(args):
    end = parse_time(args.until, utcnow())
    begin = parse_time(args.since, end - dt.timedelta(hours=1))
    if begin >= end:
        raise SystemExit("--since precisa ser anterior a --until")
    return begin, end


def cmd_doctor(args):
    """Diagnóstico: endpoint/dataset com dados, formato/fuso das datas, limite de campos e nomes de host."""
    base = get_client(args)
    token = base.token
    now = utcnow()
    local = dt.datetime.now().astimezone()
    print(f"Agora: {fmt_ts(now)} UTC  ({local.strftime('%H:%M:%S %Z')} no seu PC)")

    if args.client_id:
        API_TS["client_id"] = args.client_id.strip()
    cid = API_TS.get("client_id")
    if cid:
        print(f"Client ID usado nos filtros: {cid}")

    def probe(client, ds, rb, re_, style, begin, end, limit=1, extra="", fields="ts host requestId", order=True,
              use_cid=True):
        fmt = TS_STYLES[style]
        orig_extra = extra
        c = API_TS.get("client_id")
        if use_cid and c and ', clientIdEq' not in extra:
            extra = f', clientIdEq: "{c}"' + extra
        q = ('query { %s(limit: %d, filter: {tsRange: {%s: "%s", %s: "%s"}%s}%s) { %s } }'
             % (ds, limit, rb, begin.strftime(fmt), re_, end.strftime(fmt), extra,
                ", orderBy: [ts_DESC]" if order else "", fields))
        try:
            return client.execute(q).get(ds) or [], None
        except GraphQLError as e:
            if "client id" in str(e).lower() and API_TS.get("client_id"):
                print("   (a API não aceita filtro por clientId; seguindo sem ele)")
                API_TS["client_id"] = None
                return probe(client, ds, rb, re_, style, begin, end, limit, orig_extra, fields, order, use_cid)
            return None, str(e)

    urls = [args.url] if args.url else list(dict.fromkeys(
        [u for u in (os.environ.get("AZION_GRAPHQL_URL"), API_TS.get("url")) if u] + DEFAULT_URLS))
    windows = [("última 1 h", now - dt.timedelta(hours=1), now),
               ("últimas 24 h", now - dt.timedelta(hours=24), now),
               ("-2 d até +1 d", now - dt.timedelta(days=2), now + dt.timedelta(days=1))]

    print("\n1) Endpoints, versão da API e datasets com eventos HTTP:")
    found = None
    versions = [API_TS.get("api_version") or "3", None] if not args.api_version else [args.api_version]
    versions = list(dict.fromkeys(versions))
    combos = [(u, v) for u in urls for v in versions]
    for url, ver in combos:
        if found:
            break
        client = Client(token, url, verbose=args.verbose, version=ver)
        try:
            raw = client.execute(INTROSPECTION)
        except (GraphQLError, SystemExit) as e:
            print(f"   {url}\n     sem acesso: {short(e, 140)}")
            continue
        sch = Schema(raw)
        cands = list(dict.fromkeys(HTTP_DATASET_CANDIDATES + [sch.http_dataset]))
        print(f"   {url}  (Accept: {client.mime})")
        acct = {k: v for k, v in client.last_headers.items() if k.startswith("x-account") or k in ("x-api-version",)}
        if acct:
            print("     conta vista pela API para este token: " + ", ".join(f"{k}={v}" for k, v in acct.items()))
        for ds in cands:
            rb, re_ = range_names(sch, ds, "ts") if ds in sch.datasets else ("begin", "end")
            for label, b, e in windows:
                rows, err = probe(client, ds, rb, re_, "iso", b, e)
                if cid and not err and not rows:
                    r_nc, e_nc = probe(client, ds, rb, re_, "iso", b, e, use_cid=False)
                    if r_nc:
                        print(f"     {ds:16s} {label:14s} vazio com clientId={cid}, mas TEM eventos sem ele")
                        rows, err = r_nc, None
                        API_TS["client_id"] = None
                if err:
                    rows, err2 = probe(client, ds, rb, re_, "iso", b, e, order=False)
                    if err2:
                        print(f"     {ds:16s} {label:14s} erro: {short(err, 110)}")
                        continue
                print(f"     {ds:16s} {label:14s} {'TEM eventos' if rows else 'vazio'}"
                      + (f" · mais recente ts={rows[0].get('ts')} host={rows[0].get('host')}" if rows else ""))
                if rows and not found:
                    found = (url, client, sch, ds, rb, re_)
                    API_TS["api_version"] = ver
                if rows:
                    break
    if not found:
        found = sweep_datasets(token, urls, now, args.verbose, versions[0])
    if not found:
        print("\n   Nenhum endpoint/dataset retornou eventos HTTP com este token.")
        print("   • Confira se o token é da mesma conta (cliente) que você vê no console.")
        print("   • Descubra o que o console usa: na tela Real-Time Events, abra as ferramentas do navegador (F12) →")
        print("     aba Rede/Network → filtre por 'graphql' → clique em Consultar no console → veja a URL e o nome")
        print("     do dataset na query enviada. Me mande essa URL e o primeiro nome após 'query {'.")
        return
    url, client, sch, ds, rb, re_ = found
    API_TS.update(url=url, http_dataset=ds)

    print(f"\n2) Formato de data e fuso (em {ds}):")
    style_ok, last = None, None
    for style in TS_STYLES:
        rows, err = probe(client, ds, rb, re_, style, now - dt.timedelta(days=2), now + dt.timedelta(days=1))
        print(f"   {style:6s} " + (f"erro: {short(err, 100)}" if err else f"ok, {len(rows)} evento(s)"))
        if rows and not style_ok:
            style_ok, last = style, rows[0]
    style_ok = style_ok or "iso"
    lt = parse_event_ts((last or {}).get("ts"))
    diff_h = (lt - now).total_seconds() / 3600 if lt else 0
    shift = round(diff_h * 2) / 2 if abs(diff_h) >= 0.75 else 0
    print(f"   evento mais recente está {diff_h:+.2f} h em relação ao UTC atual → "
          + (f"compensando {shift:+g} h" if shift else "API em UTC (ok)"))
    API_TS.update(style=style_ok, shift_hours=shift)

    print("\n3) Campos aceitos e limite de campos por consulta:")
    cols = [c for c in ANALYSIS_FIELDS if c in sch.datasets[ds]["columns"] or sch.datasets[ds].get("synthetic")]
    skipped, n, limit_ok = [], len(cols), None
    for _ in range(15):
        rows, err = probe(client, ds, rb, re_, style_ok, now - dt.timedelta(hours=1), now, fields=" ".join(cols[:n]))
        if not err:
            limit_ok = n
            break
        bad = [c for c in refused_fields(err) if c in cols[:n] and c != "ts"]
        if bad:
            skipped += bad
            cols = [c for c in cols if c not in bad]
            n = min(n, len(cols))
        elif n > 8:
            print(f"   {n} campos: recusado")
            n = max(8, n - 5)
        else:
            print("   erro:", short(err, 120))
            break
    if skipped:
        print(f"   campos que este dataset não tem (ignorados): {', '.join(skipped)}")
    limit_ok = limit_ok or n
    print(f"   {limit_ok} campos: ok")
    API_TS["skip_fields"] = skipped
    API_TS["max_fields"] = limit_ok
    save_config()
    print(f"\n   Ajustes salvos em {config_path()}:\n   endpoint={url}  versão={API_TS.get('api_version') or '-'}  dataset={ds}  clientId={API_TS.get('client_id') or '-'}  formato={style_ok}  "
          f"deslocamento={shift:+g} h  máx. campos={limit_ok}")

    sb = lambda t: t + dt.timedelta(hours=shift)
    print("\n4) Hosts mais frequentes na última 1 h (amostra de até 1000 eventos):")
    rows, err = probe(client, ds, rb, re_, style_ok, sb(now - dt.timedelta(hours=1)), sb(now), limit=1000)
    if err:
        print("   erro:", err)
    else:
        for h, n in collections.Counter(r.get("host") for r in rows).most_common(10):
            print(f"     {n:6d}  {h}")
    if args.host:
        print(f"\n5) Host '{args.host}' nas últimas 24 h:")
        b, e = sb(now - dt.timedelta(hours=24)), sb(now)
        ops = sch.filter_ops(ds).get("host", {})
        tests = [("igual (eq)", f', hostEq: "{args.host}"')]
        if "Ilike" in ops:
            tests.append(("contém (ilike)", f', hostIlike: "%{args.host}%"'))
        for label, extra in tests:
            r2, err = probe(client, ds, rb, re_, style_ok, b, e, limit=5, extra=extra)
            print(f"   {label:15s}: " + (f"erro {short(err, 100)}" if err else f"{len(r2)} evento(s)"
                                          + (f" · ex.: {r2[0].get('host')} {r2[0].get('ts')}" if r2 else "")))
        part = args.host.strip().lower().split(".")[0]
        if "Ilike" in ops:
            r3, _ = probe(client, ds, rb, re_, style_ok, b, e, limit=1000, extra=f', hostIlike: "%{part}%"')
            if r3:
                print(f"   hosts com '{part}':")
                for h, n in collections.Counter(r.get("host") for r in r3).most_common(10):
                    print(f"     {n:6d}  {h}")
    print("\nPronto. Os outros comandos e o dashboard já usam esses ajustes.")


def sweep_datasets(token, urls, now, verbose=False, version=None):
    """Procura dados em qualquer dataset (para descobrir a conta/clientId do token) e,
    achando um clientId, tenta o dataset HTTP filtrando por ele."""
    print("\n   Procurando dados em TODOS os datasets (últimos 3 dias), para identificar a conta do token:")
    client_ids = collections.Counter()
    for url in urls:
        client = Client(token, url, verbose=verbose, version=version)
        try:
            sch = Schema(client.execute(INTROSPECTION))
        except (GraphQLError, SystemExit):
            continue
        print(f"   {url}")
        for ds in sorted(sch.datasets):
            cols = sch.datasets[ds]["columns"]
            if "ts" not in cols:
                continue
            rb, re_ = range_names(sch, ds, "ts")
            want = ["ts"] + [c for c in ("clientId", "accountId", "accountName", "host", "userName", "userEmail",
                                         "authorName", "title", "resourceType") if c in cols]
            q = ('query { %s(limit: 3, filter: {tsRange: {%s: "%s", %s: "%s"}}, orderBy: [ts_DESC]) { %s } }'
                 % (ds, rb, fmt_ts(now - dt.timedelta(days=3)), re_, fmt_ts(now + dt.timedelta(days=1)), " ".join(want)))
            try:
                rows = client.execute(q).get(ds) or []
            except GraphQLError as e:
                print(f"     {ds:30s} erro: {short(e, 80)}")
                continue
            if rows:
                sample = ", ".join(f"{k}={short(v, 40)}" for k, v in rows[0].items() if k != "ts" and v not in (None, ""))
                print(f"     {ds:30s} TEM dados · ts={rows[0].get('ts')} {sample}")
                for r in rows:
                    if r.get("clientId"):
                        client_ids[str(r["clientId"])] += 1
            else:
                print(f"     {ds:30s} vazio")
        http = next((d for d in HTTP_DATASET_CANDIDATES if d in sch.datasets), None)
        if http and client_ids and "clientId" in sch.filter_ops(http):
            rb, re_ = range_names(sch, http, "ts")
            for cid, _ in client_ids.most_common(3):
                q = ('query { %s(limit: 1, filter: {tsRange: {%s: "%s", %s: "%s"}, clientIdEq: "%s"}, orderBy: [ts_DESC]) { ts host } }'
                     % (http, rb, fmt_ts(now - dt.timedelta(days=2)), re_, fmt_ts(now + dt.timedelta(days=1)), cid))
                try:
                    rows = client.execute(q).get(http) or []
                except GraphQLError as e:
                    print(f"   {http} com clientId={cid}: erro {short(e, 80)}")
                    continue
                print(f"   {http} com clientId={cid}: {'TEM eventos' if rows else 'vazio'}")
        if client_ids:
            print(f"   clientId(s) vistos para este token: {', '.join(client_ids)}")
            print("   Compare com o ID da conta linx.com.br no console (menu da conta → Account Settings).")
        break  # os dois endpoints expõem os mesmos datasets; basta um
    return None


def cmd_schema(args):
    client = get_client(args)
    schema = load_schema(client, refresh=True)
    if not schema.available:
        raise SystemExit("Não foi possível ler o schema (introspection desabilitada?).")
    if args.json:
        out = {}
        for ds in sorted(schema.datasets):
            out[ds] = {"columns": schema.datasets[ds]["columns"],
                       "filters": {f: sorted(o) for f, o in schema.filter_ops(ds).items()},
                       "orderBy": schema.datasets[ds]["order_values"]}
        print(json.dumps(out if not args.dataset else out.get(args.dataset), indent=2, ensure_ascii=False))
        return
    if not args.dataset:
        print("Datasets disponíveis:\n")
        for ds in sorted(schema.datasets):
            d = schema.datasets[ds]
            if d.get("synthetic"):
                continue
            print(f"  {ds:32s} {len(d['columns']):3d} campos")
        print(f"\nDataset de requisições HTTP detectado: {schema.http_dataset}")
        print("Detalhe: azion_logs.py schema <dataset>")
        return
    ds = schema.resolve_dataset(args.dataset)
    if ds != args.dataset:
        log(f"(dataset HTTP desta conta: {ds})")
    if ds not in schema.datasets:
        raise SystemExit(f"Dataset {ds!r} não existe. Opções: {', '.join(sorted(schema.datasets))}")
    d = schema.datasets[ds]
    ops = schema.filter_ops(ds)
    print(f"Dataset {ds}\n")
    print(f"{'CAMPO':32s} {'TIPO':10s} OPERADORES DE FILTRO")
    for c in sorted(set(d["columns"]) | {k for k in ops if k != '__logic__'}):
        print(f"{c:32s} {d['columns'].get(c, '-'):10s} {', '.join(sorted(o for o in ops.get(c, {}) if o != '(raw)')) or '(só leitura)'}")
    if "__logic__" in ops:
        print(f"\nLógica suportada no filtro: {', '.join(ops['__logic__'])}")
    if d["order_values"]:
        print(f"orderBy: {', '.join(d['order_values'])}")
    print(f"Argumentos: {', '.join(d['args'])}")


def cmd_query(args):
    client = get_client(args)
    schema = load_schema(client, refresh=args.refresh_schema, disabled=args.no_introspection)
    begin, end = time_window(args)
    args.dataset = schema.resolve_dataset(args.dataset)
    filters = build_filter(schema, args.dataset, begin, end, args.where or [], args.any or [])
    cols = resolve_columns(schema, args.dataset, args.fields.split(",") if args.fields else None)
    rows = fetch(client, schema, args.dataset, filters, cols, args.max, args.page_size)
    log(f"{len(rows)} eventos em {args.dataset} ({fmt_ts(begin)} → {fmt_ts(end)} UTC)")
    tcols = args.fields.split(",") if args.fields else ([c for c in TABLE_COLUMNS if c in cols] or cols)
    write_rows(rows, args.format, cols if args.format == "csv" else tcols, args.output, args.width)


def adapt_conditions(schema: Schema, ds: str, conds: list[tuple[str, str]]) -> list[str] | None:
    """Traduz as condições para os nomes de campo do dataset (ex.: remoteAddress -> remoteAddr)."""
    if not schema.available:
        return [c for _, c in conds]
    ops = schema.filter_ops(ds)
    out = []
    for f, c in conds:
        if f in IP_FIELDS:
            alt = next((x for x in IP_FIELDS if x in ops), None)
            if not alt:
                return None
            c, f = alt + c[len(f):], alt
        if f not in ops:
            return None
        out.append(c)
    return out


def trace_conditions(args) -> list[tuple[str, str]]:
    """(campo_logico, condicao) a partir das opções do trace."""
    c = []
    if args.request_id:
        c.append(("requestId", f"requestId eq {args.request_id}"))
    if args.ip:
        c.append(("remoteAddress", f"remoteAddress eq {args.ip}"))
    if args.host:
        op = "like" if "%" in args.host else "eq"
        c.append(("host", f"host {op} {args.host}"))
    if args.uri:
        c.append(("requestUri", f"requestUri like {args.uri if '%' in args.uri else '%' + args.uri + '%'}"))
    if args.config_id:
        c.append(("configurationId", f"configurationId eq {args.config_id}"))
    return c


def cmd_trace(args):
    conds = trace_conditions(args)
    if not conds and not args.input:
        raise SystemExit("Informe ao menos um: --ip, --request-id, --host, --uri, --config-id")
    if args.input:
        rows = load_file(args.input)
        for f, c in conds:
            key, val = parse_condition(c, Schema(None), "httpEvents")
            op = key[len(f):]
            rows = [r for r in rows if match_local(r.get(f), op, val)]
        results = {"arquivo": rows}
    else:
        client = get_client(args)
        schema = load_schema(client, refresh=args.refresh_schema, disabled=args.no_introspection)
        begin, end = time_window(args)
        datasets = args.datasets.split(",") if args.datasets else None
        if not datasets:
            if schema.available:
                datasets = [ds for ds in sorted(schema.datasets) if adapt_conditions(schema, ds, conds) is not None]
                datasets.sort(key=lambda d: d != schema.http_dataset)
            else:
                datasets = [schema.http_dataset]
        results = {}
        for ds in datasets:
            try:
                flt = build_filter(schema, ds, begin, end, adapt_conditions(schema, ds, conds) or [], [])
                cols = resolve_columns(schema, ds, None)
                rows = fetch(client, schema, ds, flt, cols, args.max, args.page_size)
            except (GraphQLError, SystemExit) as e:
                log(f"[{ds}] ignorado: {e}")
                continue
            if rows:
                results[ds] = rows
            log(f"[{ds}] {len(rows)} eventos")

    bots = [b for d in BOT_DATASET_CANDIDATES for b in results.get(d, [])]
    for ds_, rs in results.items():
        if rs and "status" in rs[0] and bots:
            correlate_bots(rs, bots, add_unmatched=False)
    if args.format in ("json", "jsonl"):
        write_rows([dict(r, _dataset=ds) for ds, rs in results.items() for r in rs], args.format, [], args.output)
        return

    out = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
    total = sum(len(v) for v in results.values())
    print(f"Rastreamento: {', '.join(c for _, c in conds) or '(arquivo)'} — {total} eventos\n", file=out)
    http = next((v for k, v in results.items() if v and "status" in v[0]), [])
    if http:
        cnt = collections.Counter(classify(r)[0] for r in http)
        print("Resumo HTTP:", ", ".join(f"{k}={v}" for k, v in cnt.most_common()), file=out)
        for label, key in (("IPs", "remoteAddress"), ("Hosts", "host"), ("Status", "status"),
                           ("Edge Apps", "configurationId"), ("Regras WAF", "_rules")):
            if key == "_rules":
                c2 = collections.Counter(rid for r in http for rid in waf_rules(r.get("wafMatch")))
            else:
                c2 = collections.Counter(str(r.get(key, "-")) for r in http)
            if c2:
                print(f"  {label:11s}: " + ", ".join(f"{k} ({v})" for k, v in c2.most_common(8)), file=out)
        print(file=out)
    detail = args.request_id or total <= 3 or args.detail
    for ds, rows in results.items():
        print(f"=== {ds} ({len(rows)}) ===", file=out)
        if detail:
            for r in rows[: args.detail_limit]:
                cat, why = classify(r) if ("status" in r) else ("", "")
                print(f"--- {r.get('ts')}  requestId={r.get('requestId','-')}"
                      + (f"  ⇒ {cat}: {why}" if cat else ""), file=out)
                for k in sorted(r):
                    if k.startswith("_"):
                        continue
                    if truthy(r[k]) or k in ("status", "wafBlock"):
                        print(f"    {k:28s} {r[k]}", file=out)
                for d in waf_detail(r.get("wafMatch")):
                    print(f"    {'waf match':28s} {d}", file=out)
        else:
            for r in rows:
                if "status" in r:
                    cat, why = classify(r)
                    r = dict(r, _categoria=cat, _motivo=why)
            cols = TABLE_COLUMNS + ["_categoria"] if rows and "status" in rows[0] else list(rows[0])[:9]
            print_table([dict(r, _categoria=classify(r)[0]) if "status" in r else r for r in rows], cols, args.width, out)
        print(file=out)
    if args.output:
        out.close()
        log(f"Salvo em {args.output}")


def match_local(v, op, val) -> bool:
    s = "" if v is None else str(v)
    if op == "Eq":
        return s == str(val)
    if op == "Ne":
        return s != str(val)
    if op in ("Like", "Ilike"):
        pat = "^" + re.escape(str(val)).replace("%", ".*").replace("_", ".") + "$"
        return re.match(pat, s, re.I if op == "Ilike" else 0) is not None
    if op == "In":
        return s in [str(x) for x in val]
    return True


def fetch_http(client: Client, schema: Schema, begin, end, where: list[str], blocks_only=True,
               include_5xx=True, max_rows=20000, page_size=1000, any_extra: list[str] | None = None) -> list[dict]:
    """Busca eventos HTTP. Com blocks_only, traz só bloqueios/erros (403, 429, WAF, 5xx...)."""
    ds = schema.http_dataset
    cols = resolve_columns(schema, ds, ANALYSIS_FIELDS if schema.available else FALLBACK_HTTP_FIELDS, quiet=True)
    any_of = list(any_extra or [])
    if blocks_only and not any_of:
        any_of.append("status in " + ",".join(str(s) for s in BLOCK_STATUS if include_5xx or s < 500))
        if schema.available:
            ops = schema.filter_ops(ds)
            if "Eq" in ops.get("wafBlock", {}):
                any_of.append("wafBlock eq 1")
            if "IsNull" in ops.get("wafMatch", {}):
                any_of.append("wafMatch isnull false")
    try:
        filters = build_filter(schema, ds, begin, end, where, any_of)
    except SystemExit as e:
        if blocks_only and ("wafBlock" in str(e) or "wafMatch" in str(e)):
            filters = build_filter(schema, ds, begin, end, where, any_of[:1])
        else:
            raise
    rows = fetch(client, schema, ds, filters, cols, max_rows, page_size)
    return correlate_bots(rows, fetch_bots(client, schema, begin, end, where, max_rows, page_size), add_unmatched=blocks_only)


def fetch_bots(client: Client, schema: Schema, begin, end, where: list[str], max_rows, page_size) -> list[dict]:
    """Eventos do Bot Manager no mesmo período/filtros (campos de IP/ASN traduzidos)."""
    if not schema.available:
        return []
    ds = next((d for d in BOT_DATASET_CANDIDATES if d in schema.datasets), None)
    if not ds:
        return []
    ops = schema.filter_ops(ds)
    ip_field = next((f for f in IP_FIELDS if f in ops), None)
    bw = []
    for w in where:
        m = _COND.match(w)
        if not m:
            continue
        f = m.group(1)
        if f in IP_FIELDS and ip_field:
            w = ip_field + w[len(f):]
            f = ip_field
        elif f == "geolocAsn" and "asn" in ops:
            w = "asn" + w[len(f):]
            f = "asn"
        if f not in ops:
            continue  # condição não se aplica ao dataset de bots (ex.: status)
        bw.append(w)
    try:
        flt = build_filter(schema, ds, begin, end, bw, [])
        return fetch(client, schema, ds, flt, resolve_columns(schema, ds, BOT_FIELDS, quiet=True), max_rows, page_size)
    except (GraphQLError, SystemExit) as e:
        log(f"[aviso] Bot Manager ({ds}) ignorado: {e}")
        return []


def cmd_blocks(args):
    if args.input:
        events = load_file(args.input)
        title = f"Relatório de bloqueios — arquivo {os.path.basename(args.input)}"
    else:
        client = get_client(args)
        schema = load_schema(client, refresh=args.refresh_schema, disabled=args.no_introspection)
        begin, end = time_window(args)
        where = list(args.where or [])
        if args.host:
            where.append(f"host {'like' if '%' in args.host else 'eq'} {args.host}")
        if args.ip:
            where.append(f"remoteAddress eq {args.ip}")
        log(f"Buscando eventos de {fmt_ts(begin)} até {fmt_ts(end)} UTC ...")
        events = fetch_http(client, schema, begin, end, where, blocks_only=not args.all,
                            include_5xx=args.include_5xx, max_rows=args.max, page_size=args.page_size)
        title = f"Relatório de bloqueios — {fmt_ts(begin)} → {fmt_ts(end)} UTC"
        if args.raw:
            write_rows(events, "jsonl", [], args.raw)

    report, enriched = build_report(events, title, args.top)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report)
        log(f"Relatório salvo em {args.output}")
    else:
        print(report)
    if args.csv:
        cols = ["ts", "_categoria", "_motivo", "_regras_waf", "remoteAddress", "host", "configurationId",
                "requestMethod", "requestUri", "status", "upstreamStatus", "wafBlock", "wafLearning", "wafScore",
                "wafAttackFamily", "wafMatch", "geolocCountryName", "geolocAsn", "httpUserAgent", "requestId"]
        write_rows(enriched, "csv", cols, args.csv)


def cmd_tail(args):
    client = get_client(args)
    schema = load_schema(client, refresh=args.refresh_schema, disabled=args.no_introspection)
    ds = schema.resolve_dataset(args.dataset)
    cols = resolve_columns(schema, ds, ANALYSIS_FIELDS if ds == schema.http_dataset and schema.available else
                           (args.fields.split(",") if args.fields else None), quiet=True)
    any_of = list(args.any or [])
    if args.blocks_only and ds == schema.http_dataset:
        any_of.append("status in " + ",".join(str(s) for s in BLOCK_STATUS if s < 500))
        if schema.available and "Eq" in schema.filter_ops(ds).get("wafBlock", {}):
            any_of.append("wafBlock eq 1")
    cursor = utcnow() - dt.timedelta(seconds=args.lag + args.interval)
    seen = collections.deque(maxlen=20000)
    seen_set = set()
    log(f"Acompanhando {ds} a cada {args.interval}s (Ctrl+C para sair)...")
    hdr = False
    while True:
        end = utcnow() - dt.timedelta(seconds=args.lag)
        try:
            flt = build_filter(schema, ds, cursor - dt.timedelta(seconds=args.lag), end, args.where or [], any_of)
            rows = fetch(client, schema, ds, flt, cols, args.page_size, args.page_size, newest_first=False)
        except GraphQLError as e:
            log(f"[erro] {e}")
            time.sleep(args.interval)
            continue
        for r in rows:
            key = (r.get("requestId"), r.get("ts"))
            if key in seen_set:
                continue
            if len(seen) == seen.maxlen:
                seen_set.discard(seen[0])
            seen.append(key)
            seen_set.add(key)
            if args.format == "jsonl":
                if "status" in r:
                    cat, why = classify(r)
                    r = dict(r, _categoria=cat, _motivo=why)
                print(json.dumps(r, ensure_ascii=False), flush=True)
            else:
                cat, why = classify(r) if "status" in r else ("", "")
                if not hdr:
                    print(f"{'ts':19s}  {'ip':15s}  {'st':3s}  {'categoria':28s}  {'host':28s}  uri  | motivo | requestId")
                    hdr = True
                print(f"{short(r.get('ts'),19):19s}  {short(r.get('remoteAddress'),15):15s}  {short(r.get('status'),3):3s}  "
                      f"{short(cat,28):28s}  {short(r.get('host'),28):28s}  {short(r.get('requestUri'),50)}  | {why} | {r.get('requestId','-')}",
                      flush=True)
        cursor = end
        time.sleep(args.interval)


# --------------------------------------------------------------------------- #
# Dashboard local (navegador)
# --------------------------------------------------------------------------- #
CATEGORY_GROUPS = [  # (prefixo da categoria, grupo exibido) - ordem fixa = cor fixa no dashboard
    ("WAF - bloqueado", "WAF bloqueou"),
    ("Rate limit", "Rate limit (429)"),
    ("403 sem WAF", "Firewall / Network List (403)"),
    ("WAF - learning", "WAF learning / só match"),
    ("WAF - match", "WAF learning / só match"),
    ("Bot Manager", "Bot Manager"),
    ("Firewall - Drop", "Drop / Recusado (4xx)"),
    ("Recusado", "Drop / Recusado (4xx)"),
    ("Erro na edge", "Erro na edge (5xx)"),
    ("Erro de origem", "Erro de origem (5xx)"),
]


def category_group(cat: str) -> str:
    for prefix, group in CATEGORY_GROUPS:
        if cat.startswith(prefix):
            return group
    return "Sem bloqueio"


def enrich(e: dict) -> dict:
    cat, why = classify(e)
    r = dict(e)
    r["_categoria"] = cat
    r["_grupo"] = category_group(cat)
    r["_motivo"] = why
    r["_regras_waf"] = waf_rules(e.get("wafMatch"))
    r["_waf_detalhe"] = waf_detail(e.get("wafMatch"))
    if "_bot" in r:
        b = r.pop("_bot")
        r["_bot_acao"] = b.get("action")
        r["_bot_detalhe"] = {k: v for k, v in b.items() if v not in (None, "", [])}
    return r


class DashboardState:
    def __init__(self, args):
        self.args = args
        self.input_rows = load_file(args.input) if args.input else None
        self.client = None if args.input else get_client(args)
        self.schema = Schema(None) if args.input else load_schema(
            self.client, refresh=args.refresh_schema, disabled=args.no_introspection)

    def meta(self) -> dict:
        out = {"offline": self.input_rows is not None, "groups": list(dict.fromkeys([g for _, g in CATEGORY_GROUPS] + ["Sem bloqueio"])),
               "datasets": sorted(self.schema.datasets) if self.schema.available else ["httpEvents"],
               "httpDataset": self.schema.http_dataset, "fields": {}, "operators": OPERATORS}
        ds = self.schema.http_dataset
        if self.schema.available and ds in self.schema.datasets:
            out["fields"] = {f: sorted(o for o in ops if o != "(raw)")
                             for f, ops in self.schema.filter_ops(ds).items() if f != "__logic__"}
        else:
            out["fields"] = {f: ["Eq", "Ne", "In", "Like"] for f in FALLBACK_HTTP_FIELDS}
        return out

    def events(self, q: dict) -> dict:
        t0 = time.time()
        end = parse_time(q.get("until") or "now", utcnow())
        begin = parse_time(q.get("since") or "1h", end - dt.timedelta(hours=1))
        where = [w.strip() for w in q.get("where") or [] if w.strip()]
        any_of = [w.strip() for w in q.get("any") or [] if w.strip()]
        for key, field in (("host", "host"), ("ip", "remoteAddress"), ("uri", "requestUri"),
                           ("requestId", "requestId"), ("configurationId", "configurationId")):
            v = (q.get(key) or "").strip()
            if v:
                if field in ("requestUri", "host") and "%" not in v and not v.startswith("="):
                    v = f"%{v}%"  # "contém"; use =valor para busca exata
                v = v.lstrip("=")
                op = "like" if "%" in v else "eq"
                if op == "like" and field == "host" and self.schema.available and \
                        "Ilike" in self.schema.filter_ops(self.schema.http_dataset).get("host", {}):
                    op = "ilike"
                where.append(f"{field} {op} {v}")
        if (q.get("status") or "").strip():
            where.append(f"status in {q['status'].strip()}")
        blocks_only = q.get("mode", "blocks") == "blocks"
        max_rows = max(1, min(int(q.get("max") or 5000), 100000))
        if self.input_rows is not None:
            rows = []
            for r in self.input_rows:
                ts = parse_event_ts(r.get("ts"))
                if ts and not (begin <= ts <= end) and not q.get("ignoreTime"):
                    continue
                ok = True
                for w in where:
                    k, val = parse_condition(w, Schema(None), "httpEvents")
                    fld = re.match(r"([A-Za-z0-9_]+?)(%s)$" % "|".join(OPERATORS), k)
                    if fld and not match_local(r.get(fld.group(1)), fld.group(2), val):
                        ok = False
                        break
                if ok:
                    rows.append(r)
            rows = rows[:max_rows]
        else:
            rows = fetch_http(self.client, self.schema, begin, end, where, blocks_only=blocks_only,
                              include_5xx=q.get("include5xx", True), max_rows=max_rows,
                              page_size=self.args.page_size, any_extra=any_of)
        enriched = [enrich(r) for r in rows]
        if blocks_only:
            enriched = [r for r in enriched if r["_grupo"] != "Sem bloqueio"]
        return {"since": fmt_ts(begin), "until": fmt_ts(end), "count": len(enriched),
                "truncated": len(rows) >= max_rows, "elapsed": round(time.time() - t0, 2),
                "events": enriched}

    def trace(self, q: dict) -> dict:
        rid, ip = (q.get("requestId") or "").strip(), (q.get("ip") or "").strip()
        conds = []
        if rid:
            conds.append(("requestId", f"requestId eq {rid}"))
        if ip:
            conds.append(("remoteAddress", f"remoteAddress eq {ip}"))
        if not conds:
            raise ValueError("Informe requestId ou ip")
        if self.input_rows is not None:
            rows = [r for r in self.input_rows if (not rid or r.get("requestId") == rid)
                    and (not ip or r.get("remoteAddress") == ip)]
            return {"results": {self.schema.http_dataset: [enrich(r) for r in rows[:500]]}}
        end = parse_time(q.get("until") or "now", utcnow())
        begin = parse_time(q.get("since") or "24h", end - dt.timedelta(hours=24))
        datasets = [ds for ds in sorted(self.schema.datasets) if adapt_conditions(self.schema, ds, conds) is not None] \
            if self.schema.available else [self.schema.http_dataset]
        datasets.sort(key=lambda d: d != self.schema.http_dataset)
        results, errors = {}, {}
        for ds in datasets:
            try:
                flt = build_filter(self.schema, ds, begin, end, adapt_conditions(self.schema, ds, conds) or [], [])
                rows = fetch(self.client, self.schema, ds, flt, resolve_columns(self.schema, ds, None, quiet=True),
                             500 if rid else 2000, self.args.page_size)
            except (GraphQLError, SystemExit) as e:
                errors[ds] = str(e)
                continue
            if rows:
                results[ds] = rows
        bots = [b for d in BOT_DATASET_CANDIDATES for b in results.get(d, [])]
        http = results.get(self.schema.http_dataset)
        if http is not None:
            correlate_bots(http, bots, add_unmatched=False)
        for d, rows in results.items():
            results[d] = [enrich(r) if "status" in r else r for r in rows]
        return {"results": results, "errors": errors}


def make_handler(state: DashboardState, html_path: str, port: int):
    import http.server

    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "azion-logs-dashboard"

        def log_message(self, fmt, *a):
            if state.args.verbose:
                log("[http] " + fmt % a)

        def _send(self, code, body: bytes, ctype="application/json; charset=utf-8"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code, obj):
            self._send(code, json.dumps(obj, ensure_ascii=False, default=str).encode())

        def _guard(self) -> bool:
            # só aceita chamadas da própria página (protege o token contra outros sites)
            if self.headers.get("Host") not in allowed_hosts:
                self._send(403, b"host nao permitido", "text/plain")
                return False
            return True

        def do_GET(self):
            if not self._guard():
                return
            path = self.path.split("?")[0]
            if path in ("/", "/index.html"):
                with open(html_path, "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            elif path == "/api/meta":
                self._json(200, state.meta())
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self):
            if not self._guard():
                return
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                self._send(415, b"use application/json", "text/plain")
                return
            try:
                q = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                if self.path == "/api/events":
                    self._json(200, state.events(q))
                elif self.path == "/api/trace":
                    self._json(200, state.trace(q))
                else:
                    self._send(404, b"not found", "text/plain")
            except SystemExit as e:  # erros de filtro/validação
                self._json(400, {"error": str(e)})
            except (GraphQLError, ValueError) as e:
                self._json(502 if isinstance(e, GraphQLError) else 400, {"error": str(e)})
            except Exception as e:  # noqa
                self._json(500, {"error": f"{type(e).__name__}: {e}"})

    return Handler


def cmd_dashboard(args):
    import http.server
    import webbrowser
    html_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
    if not os.path.exists(html_path):
        raise SystemExit(f"Arquivo {html_path} não encontrado (deixe dashboard.html na mesma pasta do script).")
    state = DashboardState(args)
    try:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(state, html_path, args.port))
    except OSError as e:
        if e.errno in (98, 48, 10048):  # endereço em uso (Linux, macOS, Windows)
            raise SystemExit(f"A porta {args.port} já está em uso (provavelmente outro dashboard aberto).\n"
                             f"Feche o outro (Ctrl+C no terminal dele, ou: pkill -f 'azion_logs.py dashboard')\n"
                             f"ou use outra porta: azion_logs.py dashboard --port {args.port + 1}")
        raise
    url = f"http://127.0.0.1:{args.port}/"
    log(f"Dashboard em {url}  (Ctrl+C para encerrar)" + ("  [modo arquivo]" if args.input else ""))
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv=None):
    p = argparse.ArgumentParser(
        prog="azion_logs.py",
        description="Leitura automatizada dos Real-Time Events da Azion (GraphQL).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Exemplos:
  azion_logs.py doctor --host www.site.com   # diagnóstico (rode primeiro)
  azion_logs.py schema                       # lista datasets
  azion_logs.py schema http                  # campos + operadores do dataset HTTP
  azion_logs.py query -s 30m -w "status eq 403" -w "host like %api%"
  azion_logs.py query -s 2h --any "status eq 429" --any "wafBlock eq 1" -f csv -o bloqueios.csv
  azion_logs.py trace --request-id 246476cb25a7199c314...
  azion_logs.py trace --ip 200.248.78.99 -s 24h
  azion_logs.py blocks -s 6h -o relatorio.md --csv bloqueios.csv
  azion_logs.py tail --blocks-only
  azion_logs.py dashboard                    # abre http://127.0.0.1:8080

Operadores: eq ne in notIn like ilike notLike gt gte lt lte range isNull
(ou = != > >= < <= ~ ~*).  like usa %: "requestUri like %/login%".
in: "status in 403,429".  range: "status range 400..499".""")
    p.add_argument("--token", help="Personal Token (padrão: $AZION_TOKEN)")
    p.add_argument("--url", help=f"Endpoint GraphQL (padrão: $AZION_GRAPHQL_URL ou {DEFAULT_URLS[0]})")
    p.add_argument("-v", "--verbose", action="store_true", help="Mostra as queries GraphQL enviadas")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp, window=True):
        if window:
            sp.add_argument("-s", "--since", default="1h", help="Início: 15m, 2h, 7d ou ISO UTC (padrão 1h)")
            sp.add_argument("-u", "--until", default="now", help="Fim: 'now' ou ISO UTC")
        sp.add_argument("--max", type=int, default=5000, help="Máximo de eventos (padrão 5000)")
        sp.add_argument("--page-size", type=int, default=1000, help="Eventos por chamada (padrão 1000)")
        sp.add_argument("--refresh-schema", action="store_true", help="Força nova leitura do schema")
        sp.add_argument("--no-introspection", action="store_true", help="Não consulta o schema (usa campos padrão)")
        sp.add_argument("--width", type=int, default=40, help="Largura máxima das colunas da tabela")

    sp = sub.add_parser("schema", help="Lista datasets, campos e operadores")
    sp.add_argument("dataset", nargs="?")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_schema)

    sp = sub.add_parser("query", help="Consulta genérica com filtros")
    sp.add_argument("-d", "--dataset", default=None, help="Dataset (padrão: o de requisições HTTP da conta)")
    sp.add_argument("-w", "--where", action="append", help="Condição AND: 'campo operador valor' (repetível)")
    sp.add_argument("--any", action="append", help="Condição OR: casa qualquer uma (repetível)")
    sp.add_argument("--fields", help="Campos separados por vírgula (padrão: todos)")
    sp.add_argument("-f", "--format", choices=["table", "json", "jsonl", "csv"], default="table")
    sp.add_argument("-o", "--output")
    common(sp)
    sp.set_defaults(func=cmd_query)

    sp = sub.add_parser("trace", help="Rastreia IP / Request ID / Host / URI em todos os datasets")
    sp.add_argument("--ip")
    sp.add_argument("--request-id")
    sp.add_argument("--host", help="Host exato ou com % (like)")
    sp.add_argument("--uri", help="Trecho da URI")
    sp.add_argument("--config-id", help="configurationId (Edge Application)")
    sp.add_argument("--datasets", help="Datasets separados por vírgula (padrão: todos que aceitam o filtro)")
    sp.add_argument("--detail", action="store_true", help="Mostra todos os campos de cada evento")
    sp.add_argument("--detail-limit", type=int, default=50)
    sp.add_argument("-i", "--input", help="Analisar arquivo (json/jsonl/csv) em vez da API")
    sp.add_argument("-f", "--format", choices=["text", "json", "jsonl"], default="text")
    sp.add_argument("-o", "--output")
    common(sp)
    sp.set_defaults(func=cmd_trace)

    sp = sub.add_parser("blocks", help="Relatório: quais regras/IPs/hosts estão bloqueando")
    sp.add_argument("--host", help="Restringe a um host (aceita %)")
    sp.add_argument("--ip", help="Restringe a um IP")
    sp.add_argument("-w", "--where", action="append", help="Condição AND extra")
    sp.add_argument("--all", action="store_true", help="Busca todos os eventos (não só bloqueios) e classifica localmente")
    sp.add_argument("--no-5xx", dest="include_5xx", action="store_false", help="Ignora erros 5xx")
    sp.add_argument("--top", type=int, default=20)
    sp.add_argument("-i", "--input", help="Analisar arquivo (json/jsonl/csv) em vez da API")
    sp.add_argument("-o", "--output", help="Salva o relatório Markdown")
    sp.add_argument("--csv", help="Salva eventos classificados em CSV")
    sp.add_argument("--raw", help="Salva eventos brutos em JSONL (para reanalisar com -i)")
    common(sp)
    sp.set_defaults(func=cmd_blocks, max=20000)

    sp = sub.add_parser("tail", help="Acompanha eventos novos em tempo real")
    sp.add_argument("-d", "--dataset", default=None, help="Dataset (padrão: o de requisições HTTP da conta)")
    sp.add_argument("-w", "--where", action="append")
    sp.add_argument("--any", action="append")
    sp.add_argument("--fields")
    sp.add_argument("--blocks-only", action="store_true", help="Só bloqueios (403/429/WAF...)")
    sp.add_argument("--interval", type=int, default=15, help="Segundos entre consultas")
    sp.add_argument("--lag", type=int, default=30, help="Atraso de ingestão considerado (s)")
    sp.add_argument("-f", "--format", choices=["text", "jsonl"], default="text")
    common(sp, window=False)
    sp.set_defaults(func=cmd_tail)

    sp = sub.add_parser("doctor", help="Diagnóstico: conexão, fuso/formato de data, volume e hosts")
    sp.add_argument("--host", help="Host para verificar (ex.: share.linx.com.br)")
    sp.add_argument("--api-version", help="Força a versão no Accept (ex.: 3). Padrão: testa 3 e sem versão")
    sp.add_argument("--client-id", help="Client ID da conta (console: menu da conta → Account Settings)")
    sp.set_defaults(func=cmd_doctor)

    sp = sub.add_parser("dashboard", help="Abre um dashboard local no navegador")
    sp.add_argument("--port", type=int, default=8080)
    sp.add_argument("--no-browser", action="store_true", help="Não abre o navegador automaticamente")
    sp.add_argument("-i", "--input", help="Usa um arquivo (json/jsonl/csv) em vez da API")
    common(sp, window=False)
    sp.set_defaults(func=cmd_dashboard)

    args = p.parse_args(argv)
    load_config()
    try:
        args.func(args)
    except GraphQLError as e:
        raise SystemExit(f"Erro da API: {e}\nDica: use -v para ver a query e 'schema' para conferir campos.")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
