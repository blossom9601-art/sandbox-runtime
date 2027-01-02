# SPDX-License-Identifier: Apache-2.0
"""Linux owner endpoint, no appliance configured. All runs MUST be denied."""
import json,os,subprocess as sp,sys,tempfile,shutil
from pathlib import Path
# These tests expect explicit, trusted executables. No service is contacted beyond the temporary socket.
assert __debug__ and sys.platform=='linux' and os.getuid()!=0 and os.getuid()==os.geteuid()
repo=Path(__file__).resolve().parents[2]
node=Path(shutil.which('node')or'').resolve(strict=True)
assert node.is_file()and node.is_absolute()
assert len(sys.argv)==2, 'expected absolute path to prebuilt SDK verifier'
binary=Path(sys.argv[1])
assert binary.resolve(strict=True)==binary and binary.is_file()
storage=tempfile.TemporaryDirectory(prefix='sandbox-sdk-')
root=Path(storage.name)
sys.path.insert(0,str(repo/'sdk/python'))
from sandbox_agent import Agent,AgentError,job
assert os.getuid()!=0
env=dict(HOME=os.environ['HOME'],PATH=os.environ['PATH'],LANG='C.UTF-8',
         SANDBOX_AGENT_STATE=str(root/'state'),SANDBOX_AGENT_PROJECT='sdk')
sock=root/'state/agent-v1.sock'
proc=sp.Popen([node,repo/'bin/sandbox.js','ai','serve'],stdout=sp.PIPE,env=env)
try:
    assert json.loads(proc.stdout.readline())['ready']
    c=Agent(sock)
    assert c.identity()['project']=='sdk' and len(c.profiles()['profiles'])==8
    job1=job(language='python',program='print(17)')
    assert c.plan(job1)['policy']['network']=='deny'
    r=c.run(job1)
    assert r['receipt']['failure']=='APPLIANCE_PIN_REQUIRED' and r['receipt']['phase']=='denied' and not r['duplicate']
    rid=job1['requestId']
    assert c.receipt(rid)==r['receipt'] and c.receipts()['rows'][0]['receipt']==r['receipt']
    assert c.run(job1)['duplicate'] and len(c.report()['pairs'])==1
    for fn,code in [(lambda:c.run(dict(job1,program='print(33)')),'REQUEST_CHANGED'),(lambda:c.receipt('..'),'INVALID_REQUEST_ID'),
                    (lambda:c.plan({'language':'shell','profile':'internal-api'}),'LANGUAGE_DENIED'),
                    (lambda:c.plan({'language':'python','profile':'internal-api'}),'EGRESS_BACKEND_REQUIRED')]:
        try:fn();raise AssertionError()
        except AgentError as exc:assert exc.code==code
    for args in [[node,repo/'sdk/verify/client.mjs'],[binary]]:
        result=sp.run(args+[str(sock),rid],capture_output=True,env=env,timeout=21)
        if result.returncode:print(result.stderr.decode(errors='replace')[-450:],file=sys.stderr)
        assert result.returncode==0 and result.stdout.startswith(b'ok ')
    assert len(c.audit()['rows'])==6 and len(c.receipts()['rows'])==3
    assert len(c.report(after=2)['pairs'])==2
    samples={'PlanInput':{'language':'shell'},'RunInput':job1,'EffectivePlan':c.plan(job1),
        'Profiles':c.profiles(),'Identity':c.identity(),'Execution':r,'Receipt':c.receipt(rid),
        'Receipts':c.receipts(),'Audit':c.audit(),'Report':c.report()}
    assert 'print(17)' not in json.dumps({k:v for k,v in samples.items() if k!='RunInput'})
    del samples['RunInput']
    assert set(samples)<=set(json.loads((repo/'sdk/openapi.json').read_bytes())['components']['schemas'])
    assert all(rec['receipt']['failure']=='APPLIANCE_PIN_REQUIRED' for rec in c.receipts()['rows'])
    for item in (root/'state').iterdir():
        if item.is_file():assert b'print(17)' not in item.read_bytes()
    print(json.dumps(dict(sdk=['python','javascript','go'],kernel='linux',
         accepted=0,denied=3,records=3,audit=6,sharedRequest='same-receipt',changed=409)))
finally:
    proc.terminate()
    assert proc.wait(timeout=15)==0
    assert not sock.exists()
    storage.cleanup()
