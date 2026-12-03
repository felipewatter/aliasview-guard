import contextlib
import copy
import io
import ipaddress
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from aliasview_guard.model import InputError, load, parse_policy, parse_snapshot, instant, name, ip, MAX_HOPS
from aliasview_guard.engine import RULES, suffix_match, resolve, evaluate, report, sarif
from aliasview_guard.cli import main
ROOT=Path(__file__).resolve().parents[1]
NOW=instant('2026-12-03T13:00:00Z')
def example(n):return json.loads((ROOT/'examples'/f'{n}.json').read_text(encoding='utf-8'))
def data(p,s):return parse_snapshot(s,p,NOW)
class ModelTests(unittest.TestCase):
    def setUp(self):self.p=example('policy');self.s=example('baseline')
    def bp(self,edit):
        edit(self.p)
        with self.assertRaises(InputError):parse_policy(self.p)
    def bs(self,edit):
        edit(self.s)
        with self.assertRaises(InputError):data(parse_policy(self.p),self.s)
    def test_policy_extra(self):self.bp(lambda x:x.update(extra=1))
    def test_schema_bool(self):self.bp(lambda x:x.update(schema_version=True))
    def test_age_zero(self):self.bp(lambda x:x.update(max_age_seconds=0))
    def test_skew_too_large(self):self.bp(lambda x:x.update(max_skew_seconds=7201))
    def test_contracts_empty(self):self.bp(lambda x:x.update(contracts=[]))
    def test_contract_duplicate(self):self.bp(lambda x:x['contracts'].append(x['contracts'][0]))
    def test_invalid_id(self):self.bp(lambda x:x['contracts'][0].update(id='x\n'))
    def test_noncanonical_host(self):self.bp(lambda x:x['contracts'][0].update(name='Web.example.'))
    def test_host_no_dot(self):self.bp(lambda x:x['contracts'][0].update(name='web.example'))
    def test_host_label(self):
        for host in ('-bad.example.','bad-.example.','a..example.','*.example.','é.example.','a'*64+'.example.','.'):
            with self.subTest(host=host),self.assertRaises(InputError):name(host)
    def test_invalid_exp(self):self.bp(lambda x:x['contracts'][0].update(expectation=[]))
    def test_duplicate_suffix(self):self.bp(lambda x:x['contracts'][0].update(allowed_target_suffixes=['example.','example.']))
    def test_invalid_net(self):self.bp(lambda x:x['contracts'][0].update(allowed_networks=['192.0.2.1/24']))
    def test_network_required(self):self.bp(lambda x:x['contracts'][0].update(allowed_networks=[]))
    def test_incompatible_family(self):self.bp(lambda x:x['contracts'][0].update(allowed_networks=['192.0.2.0/24']))
    def test_family_five(self):self.bp(lambda x:x['contracts'][0].update(required_families=[5]))
    def test_negative_address_policy(self):self.bp(lambda x:x['contracts'][2].update(allowed_networks=['192.0.2.0/24']))
    def test_hops_bound(self):self.bp(lambda x:x['contracts'][0].update(max_hops=MAX_HOPS+1))
    def test_boolean(self):self.bp(lambda x:x['contracts'][0].update(require_dnssec=1))
    def test_separation_unknown(self):self.bp(lambda x:x['separation'][0].update(right='missing'))
    def test_separation_same(self):self.bp(lambda x:x['separation'][0].update(right='public-web'))
    def test_separation_same_view(self):self.bp(lambda x:x['separation'][0].update(right='api'))
    def test_separation_negative(self):self.bp(lambda x:x['separation'][0].update(right='admin-hidden',left='private-web'))
    def test_separation_duplicate(self):self.bp(lambda x:x['separation'].append(dict(id='second',left='private-web',right='public-web')))
    def test_snapshot_extra(self):self.bs(lambda x:x.update(extra=1))
    def test_empty_views(self):self.bs(lambda x:x.update(views=[]))
    def test_duplicate_views(self):self.bs(lambda x:x['views'].append(x['views'][0]))
    def test_stale(self):self.bs(lambda x:x['views'][0].update(observed_at='2026-12-03T10:59:59Z'))
    def test_future(self):self.bs(lambda x:x['views'][0].update(observed_at='2026-12-03T13:00:01Z'))
    def test_skew(self):self.bs(lambda x:x['views'][0].update(observed_at='2026-12-03T12:05:01Z'))
    def test_boundary(self):
        self.s['views'][0]['observed_at']='2026-12-03T11:00:00Z';self.s['views'][1]['observed_at']='2026-12-03T11:05:00Z';data(parse_policy(self.p),self.s)
    def test_bad_date(self):self.bs(lambda x:x['views'][0].update(observed_at='2026-02-30T12:00:00Z'))
    def test_offset(self):self.bs(lambda x:x['views'][0].update(observed_at='2026-12-03T12:00:00+00:00'))
    def test_duplicate_node(self):self.bs(lambda x:x['views'][0]['nodes'].append(x['views'][0]['nodes'][0]))
    def test_bad_kind(self):self.bs(lambda x:x['views'][0]['nodes'][0].update(kind='dname'))
    def test_bad_dnssec(self):self.bs(lambda x:x['views'][0]['nodes'][0].update(dnssec='unknown'))
    def test_alias_data(self):self.bs(lambda x:x['views'][0]['nodes'][0].update(addresses=['192.0.2.1']))
    def test_alias_target(self):self.bs(lambda x:x['views'][0]['nodes'][0].update(target=None))
    def test_address_empty(self):self.bs(lambda x:x['views'][0]['nodes'][1].update(addresses=[]))
    def test_address_target(self):self.bs(lambda x:x['views'][0]['nodes'][1].update(target='example.'))
    def test_negative_data(self):self.bs(lambda x:x['views'][0]['nodes'][2].update(addresses=['192.0.2.1']))
    def test_duplicate_ip(self):self.bs(lambda x:x['views'][0]['nodes'][1].update(addresses=['192.0.2.1']*2))
    def test_mapped_ip(self):self.bs(lambda x:x['views'][0]['nodes'][1].update(addresses=['::ffff:c000:201']))
    def test_mapped_network(self):self.bp(lambda x:x['contracts'][0].update(allowed_networks=['::ffff:0:0/96']))
    def test_noncanonical_ip(self):self.bs(lambda x:x['views'][0]['nodes'][1].update(addresses=['2001:0db8::1']))
    def test_scoped_ip(self):self.bs(lambda x:x['views'][0]['nodes'][1].update(addresses=['fe80::1%eth0']))
    def test_total_budget(self):
        with patch('aliasview_guard.model.MAX_NODES',8):self.bs(lambda x:None)
    def test_view_budget(self):
        p=parse_policy(self.p)
        with patch('aliasview_guard.model.MAX_VIEWS',1):
            self.bp(lambda x:None)
            with self.assertRaises(InputError):data(p,self.s)
    def test_strict_json(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'input'
            for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":1.1}',b'\xff',b'{',b'['*3000):
                with self.subTest(raw=raw[:20]):
                    p.write_bytes(raw)
                    with self.assertRaises(InputError):load(p)
            p.write_bytes(b'{"x":1}');self.assertEqual(load(p),{'x':1})
            with patch('aliasview_guard.model.MAX_BYTES',2):
                with self.assertRaises(InputError):load(p)
            with self.assertRaises(InputError):load(p.with_name('missing'))
    def test_nonregular(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(InputError):load(d)
            if hasattr(os,'mkfifo'):
                p=Path(d)/'pipe';os.mkfifo(p)
                with self.assertRaises(InputError):load(p)
            p=Path(d)/'file';p.write_text('{}');l=Path(d)/'link'
            try:l.symlink_to(p)
            except (OSError,NotImplementedError):return
            with self.assertRaises(InputError):load(l)
class EngineTests(unittest.TestCase):
    def setUp(self):self.raw=example('policy');self.p=parse_policy(self.raw);self.b=example('baseline');self.c=example('candidate')
    def report(self,s=None,b=None,threshold='high'):
        return report(self.p,data(self.p,s or self.b),threshold,NOW,data(self.p,b) if b is not None else None)
    def test_baseline(self):self.assertEqual(self.report()['finding_count'],0)
    def test_all_rules(self):
        r=self.report(self.c,self.b);self.assertEqual(r['finding_count'],14);self.assertEqual({f['rule'] for f in r['findings']},set(RULES))
    def test_absolute_candidate(self):self.assertEqual(self.report(self.c)['finding_count'],10)
    def test_identical(self):self.assertEqual(self.report(self.c,self.c)['finding_count'],0);self.assertEqual(self.report(self.c,self.c)['candidate_finding_count'],10)
    def test_label_boundary(self):
        self.assertTrue(suffix_match('edge.example.','edge.example.'));self.assertTrue(suffix_match('x.edge.example.','edge.example.'));self.assertFalse(suffix_match('badedge.example.','edge.example.'))
    def test_missing_view(self):
        self.b['views'].pop();r=self.report();self.assertEqual({f['rule'] for f in r['findings']},{'AVG001','AVG008'})
    def test_indeterminate(self):
        self.b['views'][0]['nodes'][2].update(kind='indeterminate');self.assertEqual([f['rule'] for f in self.report()['findings']],['AVG001'])
    def test_nodata_distinct(self):
        self.b['views'][0]['nodes'][2].update(kind='nodata');self.assertEqual([f['rule'] for f in self.report()['findings']],['AVG003']);self.raw['contracts'][2]['expectation']='nodata';self.p=parse_policy(self.raw);self.assertEqual(self.report()['finding_count'],0)
    def test_hop_limit(self):
        self.raw['contracts'][0]['max_hops']=0;self.p=parse_policy(self.raw);self.assertTrue(any(f['detail']=='hop-limit' for f in self.report()['findings']))
    def test_exact_hop_limit(self):
        self.raw['contracts'][0]['max_hops']=1;self.p=parse_policy(self.raw);self.assertEqual(self.report()['finding_count'],0)
    def test_self_cycle(self):
        self.b['views'][0]['nodes'][0]['target']='web.example.';self.assertTrue(any(f['detail']=='cycle' for f in self.report()['findings']))
    def test_optional_dnssec_bogus(self):
        self.raw['contracts'][0]['require_dnssec']=False;self.p=parse_policy(self.raw);self.b['views'][0]['nodes'][1]['dnssec']='bogus';self.assertEqual([f['rule'] for f in self.report()['findings']],['AVG007'])
    def test_optional_insecure(self):
        self.raw['contracts'][0]['require_dnssec']=False;self.p=parse_policy(self.raw);self.b['views'][0]['nodes'][1]['dnssec']='insecure';self.assertEqual(self.report()['finding_count'],0)
    def test_dnssec_alias_insecure(self):
        self.b['views'][0]['nodes'][0]['dnssec']='insecure';self.assertEqual([f['rule'] for f in self.report()['findings']],['AVG007'])
    def test_review_disabled(self):
        self.raw['contracts'][0]['review_change']=False;self.p=parse_policy(self.raw);self.assertFalse(any(f['rule']=='AVG009' and f['subject']=='public-web' for f in self.report(self.c,self.b)['findings']))
    def test_review_healthy_drift(self):
        changed=copy.deepcopy(self.b);changed['views'][0]['nodes'][1]['addresses'][0]='192.0.2.11';r=self.report(changed,self.b);self.assertEqual([f['rule'] for f in r['findings']],['AVG009'])
    def test_order_invariant(self):
        r=self.report(self.c,self.b);self.c['views'].reverse()
        for v in self.c['views']:v['nodes'].reverse()
        self.assertEqual(r,self.report(self.c,self.b))
    def test_threshold(self):self.assertEqual(self.report(self.c,threshold='none')['gate'],'passed');self.assertEqual(self.report(self.c,threshold='critical')['gate'],'blocked')
    def test_high_only(self):
        self.b['views'][0]['nodes'].pop();self.assertEqual(self.report(threshold='critical')['gate'],'passed')
    def test_sarif(self):
        r=self.report(self.c,self.b);s=sarif(r);self.assertEqual(s['version'],'2.1.0');self.assertEqual(len(s['runs'][0]['results']),14)
    def test_reversed_baseline(self):
        with self.assertRaises(InputError):self.report(self.b,self.c)
    def test_evidence_budget(self):
        with patch('aliasview_guard.engine.MAX_VISITS',1),self.assertRaises(InputError):self.report()
    def test_finding_budget(self):
        with patch('aliasview_guard.engine.MAX_FINDINGS',1),self.assertRaises(InputError):self.report(self.c)
    def test_regression_budget(self):
        changed=copy.deepcopy(self.b);changed['views'][0]['nodes'][1]['addresses'][0]='192.0.2.11';changed['views'][1]['nodes'][1]['addresses'][0]='10.0.0.11'
        with patch('aliasview_guard.engine.MAX_FINDINGS',1),self.assertRaises(InputError):self.report(changed,self.b)
    def test_random_graph_oracle(self):
        rng=random.Random(8927)
        for _ in range(500):
            size=rng.randrange(1,25);nodes=[];links={};kinds={};hosts=[f'n{i}.edge.example.' for i in range(size)]
            for h in hosts:
                kind=rng.choice(['alias','alias','alias','address','nxdomain','nodata','indeterminate']);target=rng.choice(hosts+['absent.edge.example.']) if kind=='alias' else None
                kinds[h]=kind;links[h]=target;nodes.append(dict(name=h,kind=kind,target=target,dnssec='secure',addresses=['192.0.2.1'] if kind=='address' else []))
            limit=rng.randrange(0,10);raw=copy.deepcopy(self.raw);raw['contracts']=[dict(raw['contracts'][0],name=hosts[0],max_hops=limit)];raw['separation']=[];p=parse_policy(raw);snap=data(p,dict(schema_version=1,views=[dict(id='public',observed_at='2026-12-03T12:00:00Z',nodes=nodes)]))
            # Independent oracle: finite list walk with explicit missing/cycle/limit priority.
            path=[];cur=hosts[0]
            for step in range(limit+2):
                if cur in path:expected='cycle';break
                if cur not in kinds:expected='missing';break
                if kinds[cur]!='alias':expected=kinds[cur];break
                if step==limit:expected='hop-limit';break
                path.append(cur);cur=links[cur]
            self.assertEqual(resolve(p.contracts['public-web'],snap)['outcome'],expected)
class CLITests(unittest.TestCase):
    def args(self,n='baseline'):return ['--policy','examples/policy.json','--snapshot',f'examples/{n}.json','--as-of','2026-12-03T13:00:00Z']
    def run_cli(self,*a):return subprocess.run([sys.executable,'-m','aliasview_guard',*a],cwd=ROOT,env=dict(os.environ,PYTHONPATH=str(ROOT/'src')),capture_output=True,text=True,timeout=20)
    def test_version(self):self.assertEqual(self.run_cli('--version').stdout.strip(),'AliasView Guard 1.0.0')
    def test_help(self):self.assertEqual(self.run_cli('--help').returncode,0)
    def test_baseline(self):self.assertEqual(self.run_cli('audit',*self.args()).returncode,0)
    def test_candidate(self):
        p=self.run_cli('compare',*self.args('candidate'),'--baseline','examples/baseline.json','--format','json');self.assertEqual(p.returncode,1);self.assertEqual(json.loads(p.stdout)['finding_count'],14)
    def test_sarif(self):self.assertEqual(json.loads(self.run_cli('audit',*self.args('candidate'),'--format','sarif').stdout)['version'],'2.1.0')
    def test_bad_args(self):self.assertEqual(self.run_cli('audit','--pol','x',*self.args()[2:]).returncode,2)
    def test_no_leak(self):
        p=self.run_cli('audit','--policy','SECRET_PATH',*self.args()[2:]);self.assertEqual(p.returncode,2);self.assertNotIn('SECRET_PATH',p.stderr);self.assertEqual(p.stdout,'')
    def test_inprocess_formats(self):
        for fmt in ('text','json','sarif'):
            with self.subTest(fmt=fmt),contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(['audit','--policy',str(ROOT/'examples/policy.json'),'--snapshot',str(ROOT/'examples/candidate.json'),'--as-of','2026-12-03T13:00:00Z','--format',fmt]),1);self.assertTrue(out.getvalue())
    def test_operational_failure(self):
        with patch('aliasview_guard.cli.load',side_effect=OSError('secret')),contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(['audit','--policy','p','--snapshot','s','--as-of','2026-12-03T13:00:00Z']),2);self.assertNotIn('secret',err.getvalue())
