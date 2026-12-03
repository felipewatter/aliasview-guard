"""Bounded alias graph traversal and independent per-view contracts."""
import json
from hashlib import sha256
from .model import iso, InputError

RULES = {
    'AVG001': ('high', 'Resolution evidence missing or indeterminate'),
    'AVG002': ('critical', 'Alias cycle or hop limit exceeded'),
    'AVG003': ('critical', 'Resolution outcome differs from contract'),
    'AVG004': ('critical', 'Alias target outside allowed DNS suffixes'),
    'AVG005': ('critical', 'Address outside allowed networks'),
    'AVG006': ('high', 'Required address family missing'),
    'AVG007': ('critical', 'Bogus DNSSEC or required secure evidence absent'),
    'AVG008': ('critical', 'Separated views share terminal addresses or separation is unverified'),
    'AVG009': ('high', 'Reviewed resolution identity changed'),
}
LEVEL = {'high':1, 'critical':2}
MAX_VISITS = 20000
MAX_FINDINGS = 10000

def suffix_match(host, suffix):
    return host == suffix or host.endswith('.'+suffix)

def resolve(contract, snapshot):
    view = snapshot.views.get(contract.view)
    chain=[]; seen=set(); targets=[]; current=contract.name; hops=0
    result={'contract':contract.id,'view':contract.view,'name':contract.name,'outcome':'missing','chain':chain,'targets':targets,'addresses':[],'terminal':None}
    if view is None:
        return result
    while True:
        if current in seen:
            result.update(outcome='cycle',terminal=current); return result
        seen.add(current)
        node=view.nodes.get(current)
        if node is None:
            result['terminal']=current; return result
        chain.append({'name':current,'kind':node.kind,'dnssec':node.dnssec})
        if node.kind != 'alias':
            result.update(outcome=node.kind,terminal=current,addresses=[str(a) for a in node.addresses]); return result
        targets.append(node.target)
        if hops >= contract.max_hops:
            result.update(outcome='hop-limit',terminal=node.target); return result
        current=node.target; hops+=1

def finding(rule, subject, detail, evidence):
    severity,message=RULES[rule]
    identity=[rule,subject,detail]
    return {'rule':rule,'severity':severity,'message':message,'subject':subject,'detail':detail,'evidence':evidence,'fingerprint':sha256(json.dumps(identity,separators=(',',':')).encode()).hexdigest()}

def evaluate(policy,snapshot):
    import ipaddress
    results={}; findings=[]; visits=0
    def add(item):
        if len(findings) >= MAX_FINDINGS:
            raise InputError('finding budget exceeded; analysis incomplete')
        findings.append(item)
    for key,c in policy.contracts.items():
        r=resolve(c,snapshot); results[key]=r; outcome=r['outcome']
        visits += len(r['chain']) + len(r['addresses'])
        if visits > MAX_VISITS:
            raise InputError('evidence budget exceeded; analysis incomplete')
        if outcome in ('missing','indeterminate'):
            add(finding('AVG001',key,outcome,{'terminal':r['terminal']}))
        elif outcome in ('cycle','hop-limit'):
            add(finding('AVG002',key,outcome,{'terminal':r['terminal']}))
        elif outcome != ('address' if c.expectation=='resolve' else c.expectation):
            add(finding('AVG003',key,outcome,{'expected':c.expectation,'terminal':r['terminal']}))
        for target in sorted(set(r['targets'])):
            if not any(suffix_match(target,s) for s in c.suffixes):
                add(finding('AVG004',key,target,{'target':target}))
        for raw in r['addresses']:
            addr=ipaddress.ip_address(raw)
            if not any(addr.version==n.version and addr in n for n in c.networks):
                add(finding('AVG005',key,raw,{'address':raw}))
        if outcome=='address':
            families={ipaddress.ip_address(a).version for a in r['addresses']}
            for fam in sorted(c.families-families):
                add(finding('AVG006',key,str(fam),{'family':fam}))
        for node in r['chain']:
            if node['dnssec']=='bogus' or (c.dnssec and node['dnssec']!='secure'):
                add(finding('AVG007',key,node['name'],{'dnssec':node['dnssec']}))
    for s in policy.separation:
        left,right=results[s.left],results[s.right]
        if left['outcome']!='address' or right['outcome']!='address':
            add(finding('AVG008',s.id,'unverified',{'left':left['outcome'],'right':right['outcome']}))
        else:
            overlap=sorted(set(left['addresses']) & set(right['addresses']))
            for a in overlap:
                add(finding('AVG008',s.id,a,{'address':a,'contracts':[s.left,s.right]}))
    return results,findings

def report(policy,candidate,threshold,as_of,baseline=None):
    rows,findings=evaluate(policy,candidate)
    details={}
    if baseline is not None:
        for key in baseline.views.keys() & candidate.views.keys():
            if baseline.views[key].at > candidate.views[key].at:
                raise InputError('baseline is newer than candidate')
        old,old_findings=evaluate(policy,baseline)
        prior={f['fingerprint'] for f in old_findings}
        new=[f for f in findings if f['fingerprint'] not in prior]
        changes=[]
        for key,c in policy.contracts.items():
            if old[key]!=rows[key]:
                changes.append({'contract':key,'baseline':old[key],'candidate':rows[key]})
                if c.review_change:
                    if len(new) >= MAX_FINDINGS:
                        raise InputError('regression budget exceeded; analysis incomplete')
                    new.append(finding('AVG009',key,'resolution-changed',{'baseline_outcome':old[key]['outcome'],'candidate_outcome':rows[key]['outcome']}))
        details={'baseline_finding_count':len(old_findings),'candidate_finding_count':len(findings),'candidate_findings':findings,'changes':changes,'baseline_views_at':{k:iso(v.at) for k,v in baseline.views.items()}}
        findings=new
    blocked=threshold!='none' and any(LEVEL[f['severity']]>=LEVEL[threshold] for f in findings)
    return {'schema_version':1,'mode':'compare' if baseline is not None else 'audit','as_of':iso(as_of),'views_at':{k:iso(v.at) for k,v in candidate.views.items()},'threshold':threshold,'gate':'blocked' if blocked else 'passed','finding_count':len(findings),'findings':findings,'resolutions':list(rows.values()),**details}

def sarif(data):
    return {'version':'2.1.0','$schema':'https://json.schemastore.org/sarif-2.1.0.json','runs':[{'tool':{'driver':{'name':'AliasView Guard','rules':[{'id':k,'shortDescription':{'text':v[1]}} for k,v in RULES.items()]}},'properties':{k:v for k,v in data.items() if k not in ('resolutions','findings','candidate_findings','changes')},'results':[{'ruleId':f['rule'],'level':'error' if f['severity']=='critical' else 'warning','message':{'text':f['message']},'partialFingerprints':{'aliasview/v1':f['fingerprint']},'properties':{'subject':f['subject'],'detail':f['detail'],'evidence':f['evidence']}} for f in data['findings']]}]}
