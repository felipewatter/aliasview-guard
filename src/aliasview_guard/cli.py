"""CLI with deterministic output; no DNS queries or network calls."""
import argparse
import json
import sys
from . import __version__
from .model import InputError, load, parse_policy, parse_snapshot, instant
from .engine import report, sarif

class Parser(argparse.ArgumentParser):
    def error(self,message):
        self.exit(2,'AliasView Guard: invalid arguments; use --help\n')

def main(argv=None):
    p=Parser(prog='aliasview',description='Offline normalized DNS evidence gate',allow_abbrev=False)
    p.add_argument('--version',action='version',version=f'AliasView Guard {__version__}')
    sub=p.add_subparsers(dest='mode',required=True,parser_class=Parser)
    for mode in ('audit','compare'):
        s=sub.add_parser(mode,allow_abbrev=False)
        s.add_argument('--policy',required=True);s.add_argument('--snapshot',required=True);s.add_argument('--as-of',required=True)
        if mode=='compare':s.add_argument('--baseline',required=True)
        s.add_argument('--format',choices=('text','json','sarif'),default='text')
        s.add_argument('--fail-on',choices=('high','critical','none'),default='high')
    a=p.parse_args(argv)
    try:
        now=instant(a.as_of);policy=parse_policy(load(a.policy));candidate=parse_snapshot(load(a.snapshot),policy,now)
        baseline=parse_snapshot(load(a.baseline),policy,now) if a.mode=='compare' else None
        data=report(policy,candidate,a.fail_on,now,baseline)
        if a.format=='json':print(json.dumps(data,sort_keys=True,indent=2))
        elif a.format=='sarif':print(json.dumps(sarif(data),sort_keys=True,indent=2))
        else:
            print(f"AliasView Guard {__version__} | {a.mode} | {data['gate']} | {data['finding_count']} findings")
            for f in data['findings']:print(f"{f['rule']} [{f['severity']}] {f['subject']} / {f['detail']} | {f['message']}")
        return 1 if data['gate']=='blocked' else 0
    except InputError as exc:
        print(f'AliasView Guard: {exc}',file=sys.stderr);return 2
    except (OSError,OverflowError,RecursionError):
        print('AliasView Guard: incomplete analysis',file=sys.stderr);return 2
