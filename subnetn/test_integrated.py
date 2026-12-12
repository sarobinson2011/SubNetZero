"""Join the simulated host and synthetic evidence fixtures through the real CLI worker."""
import json
from pathlib import Path
import sys, subprocess, tempfile, tarfile, shutil, os
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_host as h
import test_review as r
import n_review, n_cli
app=Path(sys.argv[1]).resolve()

def integrated():
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as t:
        home=Path(t).resolve()
        job=home/'job'
        job.mkdir()
        world=h.World(job,'good',None)
        plan=world.plan
        n_cli.save(job/'status.json',dict(state='PLANNED',slots={}))
        n_cli.save(job/'environment.json',dict(platform='fixture',python=sys.version,source_commit=plan['source_commit'],
                       package_sha256=plan['package_sha256'],inventory=plan['inventory']))
        fake={'boots':{},'gates':{}}
        def lab(job,plan,c,guard):
            guest=world.lab(job,plan,c,guard)
            oldstart,oldsample=guest.start,guest.sample
            s=c['slot']
            folder=job/c['evidence_path']
            counter={}
            def start():
                oldstart()
                folder.rmdir()
                r.make(job,c,'graduation',fake)
            def sample(gate):
                result=oldsample(gate)
                if result is None or gate=='done':
                    return result
                counter[gate]=counter.get(gate,60)+1
                return dict(fake['gates'][s][gate]['samples'][0],guest_ns=counter[gate])
            def release(gate,action):
                world.acks.append((s,gate))
                ack=fake['gates'][s][gate]['ack']
                ack['action_id']=action
                return ack
            def export(partial=False):
                assert not partial
                arc=folder/'evidence.tar.gz'
                with tempfile.TemporaryDirectory() as scratch:
                    root=Path(scratch)
                    output=n_review.unpack(arc,root)
                    for gate,proof in fake['gates'][s].items():
                        r.write(output/f'diagnostic/private/raw/private/case-{gate}/released.json',proof['ack'])
                    (output/'SHA256SUMS').unlink()
                    r.seal(root,'output/SHA256SUMS',output.rglob('*'))
                    with tarfile.open(arc,'w:gz',format=tarfile.GNU_FORMAT) as f:
                        f.add(output,arcname='output')
                return n_review.export(job,plan,s,fake['boots'][s])
            guest.start,guest.sample,guest.release,guest.export=start,sample,release,export
            return guest
        with patch.object(h.host,'time',world),patch.object(n_cli,'time',world),patch.object(h.n_plan,'observe',world.observe), \
             patch.dict(sys.modules,n_vm=SimpleNamespace(Lab=lab)),patch.object(Path,'home',return_value=home):
            n_cli.ledger(plan).write_text(plan['plan_sha256'])
            assert n_cli.worker(job)==0,n_cli.read(job/'status.json')
        arc=job/n_cli.RETURN
        with tempfile.TemporaryDirectory() as dest:
            copy=Path(dest)/arc.name
            shutil.copyfile(arc,copy)
            for op,args in [('review',[]),('review-slot',['02'])]:
                proc=subprocess.run([sys.executable,'-IB',str(app),op,str(copy),n_cli.digest(arc),*args],
                                     capture_output=True,cwd=dest)
                assert proc.returncode==0,proc.stderr
                result=json.loads(proc.stdout)
                assert len(result['slots'])==(1 if args else 3)
            print('PASS synthetic graduation full archive, relocated CLI and slot-only replay')
if __name__=='__main__':
    integrated()
