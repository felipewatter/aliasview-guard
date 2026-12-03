"""Strict local snapshot model. The collector and evidence provenance are external."""
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
import ipaddress
import json
import os
import re
import stat

MAX_BYTES = 8 * 1024 * 1024
MAX_VIEWS = 32
MAX_NODES = 20000
MAX_CONTRACTS = 2000
MAX_PAIRS = 2000
MAX_ADDRESSES = 32
MAX_RULES = 32
MAX_HOPS = 64
IDENT = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
STATES = ("secure", "insecure", "bogus", "indeterminate")
KINDS = ("alias", "address", "nxdomain", "nodata", "indeterminate")

class InputError(ValueError):
    """Invalid or incomplete input: must never approve a change."""

def need(ok, message):
    if not ok:
        raise InputError(message)

def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def bad_number(_):
    raise InputError("non-integer JSON number")

def load(path):
    try:
        need(stat.S_ISREG(os.lstat(path).st_mode), "input must be a regular non-symlink file")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as f:
            need(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "input must be regular")
            raw = f.read(MAX_BYTES + 1)
        need(len(raw) <= MAX_BYTES, "input exceeds size limit")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_float=bad_number, parse_constant=bad_number)
    except InputError:
        raise
    except (OSError, ValueError, UnicodeError, RecursionError):
        raise InputError("cannot read strict UTF-8 JSON") from None

def obj(x, fields):
    need(type(x) is dict and set(x) == set(fields), "invalid object fields")
    return x

def seq(x, limit, minimum=0):
    need(type(x) is list and minimum <= len(x) <= limit, "invalid array size")
    return x

def integer(x, lo, hi):
    need(type(x) is int and lo <= x <= hi, "invalid bounded integer")
    return x

def boolean(x):
    need(type(x) is bool, "expected boolean")
    return x

def ident(x):
    need(type(x) is str and IDENT.fullmatch(x) is not None, "invalid identifier")
    return x

def name(x):
    need(type(x) is str and 2 <= len(x) <= 254 and x.endswith('.') and all(LABEL.fullmatch(p) for p in x[:-1].split('.')), "expected canonical lowercase absolute hostname")
    return x

def instant(x):
    need(type(x) is str and STAMP.fullmatch(x) is not None, "expected UTC timestamp")
    try:
        return datetime.strptime(x, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise InputError("invalid UTC timestamp") from None

def iso(x):
    return x.isoformat(timespec="seconds").replace("+00:00", "Z")

def ip(x, network=False):
    need(type(x) is str and len(x) <= 43 and '%' not in x, "invalid IP evidence")
    try:
        v = ipaddress.ip_network(x, strict=True) if network else ipaddress.ip_address(x)
    except ValueError:
        raise InputError("invalid IP evidence") from None
    need(str(v) == x, "IP evidence must be canonical")
    # IPv4-mapped IPv6 addresses are excluded to avoid ambiguous policy families.
    if v.version == 6:
        mapped = ipaddress.IPv6Network('::ffff:0:0/96')
        need(not (v.subnet_of(mapped) if network else v in mapped), "IPv4-mapped IPv6 evidence unsupported")
    return v

def unique(items):
    result = frozenset(items)
    need(len(result) == len(items), "duplicate record")
    return result

@dataclass(frozen=True)
class Node:
    kind: str
    dnssec: str
    target: str | None
    addresses: tuple

@dataclass(frozen=True)
class View:
    at: datetime
    nodes: dict

@dataclass(frozen=True)
class Contract:
    id: str
    view: str
    name: str
    expectation: str
    suffixes: frozenset
    networks: frozenset
    families: frozenset
    dnssec: bool
    max_hops: int
    review_change: bool

@dataclass(frozen=True)
class Separation:
    id: str
    left: str
    right: str

@dataclass(frozen=True)
class Policy:
    max_age: int
    max_skew: int
    contracts: dict
    separation: tuple

@dataclass(frozen=True)
class Snapshot:
    views: dict

def parse_policy(x):
    obj(x, ("schema_version", "max_age_seconds", "max_skew_seconds", "contracts", "separation"))
    integer(x['schema_version'], 1, 1)
    age = integer(x['max_age_seconds'], 1, 604800)
    skew = integer(x['max_skew_seconds'], 0, age)
    contracts = {}
    for c in seq(x['contracts'], MAX_CONTRACTS, 1):
        obj(c, ("id", "view", "name", "expectation", "allowed_target_suffixes", "allowed_networks", "required_families", "require_dnssec", "max_hops", "review_change"))
        key, view, host = ident(c['id']), ident(c['view']), name(c['name'])
        need(key not in contracts, "duplicate contract ID")
        exp = c['expectation']
        need(type(exp) is str and exp in ('resolve', 'nxdomain', 'nodata'), "invalid expectation")
        suffixes = unique([name(y) for y in seq(c['allowed_target_suffixes'], MAX_RULES)])
        networks = unique([ip(y, True) for y in seq(c['allowed_networks'], MAX_RULES)])
        families = unique([integer(y, 4, 6) for y in seq(c['required_families'], 2)])
        need(families <= {4, 6}, "invalid required address family")
        if exp == 'resolve':
            need(bool(networks) and families <= {n.version for n in networks}, "resolve requires compatible allowed networks")
        else:
            need(not networks and not families, "negative contract cannot contain address policy")
        contracts[key] = Contract(key, view, host, exp, suffixes, networks, families, boolean(c['require_dnssec']), integer(c['max_hops'], 0, MAX_HOPS), boolean(c['review_change']))
    need(len({c.view for c in contracts.values()}) <= MAX_VIEWS, "too many contracted views")
    separation = []
    ids, combinations = set(), set()
    for s in seq(x['separation'], MAX_PAIRS):
        obj(s, ('id','left','right'))
        key, left, right = ident(s['id']), ident(s['left']), ident(s['right'])
        pair = frozenset((left,right))
        need(key not in ids and len(pair)==2 and pair not in combinations and pair <= contracts.keys(), "invalid or duplicate separation")
        a,b = contracts[left],contracts[right]
        need(a.view != b.view and a.expectation == b.expectation == 'resolve', "separation requires two resolving contracts in different views")
        ids.add(key); combinations.add(pair)
        separation.append(Separation(key,*sorted(pair)))
    return Policy(age,skew,dict(sorted(contracts.items())),tuple(sorted(separation,key=lambda s:s.id)))

def parse_snapshot(x, policy, as_of):
    obj(x, ('schema_version','views'))
    integer(x['schema_version'],1,1)
    views = {}; total = 0
    for v in seq(x['views'],MAX_VIEWS,1):
        obj(v, ('id','observed_at','nodes'))
        key, at = ident(v['id']), instant(v['observed_at'])
        need(key not in views, 'duplicate view ID')
        need(at <= as_of and as_of-at <= timedelta(seconds=policy.max_age), 'snapshot stale or future-dated')
        nodes={}
        for n in seq(v['nodes'],MAX_NODES):
            total += 1
            need(total <= MAX_NODES, 'total node budget exceeded')
            obj(n, ('name','kind','dnssec','target','addresses'))
            host,kind,state=name(n['name']),n['kind'],n['dnssec']
            need(host not in nodes, 'duplicate node in view')
            need(type(kind) is str and kind in KINDS and type(state) is str and state in STATES, 'invalid node kind or DNSSEC state')
            addresses=unique([ip(a) for a in seq(n['addresses'],MAX_ADDRESSES)])
            target=n['target']
            if kind=='alias':
                target=name(target);need(not addresses,'alias cannot contain addresses')
            elif kind=='address':
                need(target is None and bool(addresses),'address node requires addresses and no target')
            else:
                need(target is None and not addresses,'negative or indeterminate node cannot contain data')
            nodes[host]=Node(kind,state,target,tuple(sorted(addresses,key=lambda a:(a.version,int(a)))))
        views[key]=View(at,nodes)
    times=[v.at for v in views.values()]
    need(max(times)-min(times) <= timedelta(seconds=policy.max_skew),'view timestamps exceed allowed skew')
    return Snapshot(dict(sorted(views.items())))
