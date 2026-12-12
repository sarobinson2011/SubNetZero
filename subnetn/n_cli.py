"""SubNetN private Ubuntu operator."""
import argparse, hashlib, json, os, platform, re, secrets, subprocess, sys, tarfile, tempfile, time, zlib
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import inventory_access as ia
from live_overlap import operator_lock
from build_info import SOURCE_COMMIT
import n_plan

RETURN='SubNetN-Return.tar.gz'
APP=Path(sys.argv[0]).resolve()

def require(ok,msg):
    if not ok:
        raise ValueError(msg)

def stamp():
    return datetime.now(timezone.utc).isoformat()

def digest(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,'duplicate field '+k)
        d[k]=v
    return d

def read(p):
    require(not p.is_symlink() and p.is_file(),f'missing or linked file {p}')
    return json.loads(p.read_text(),object_pairs_hook=unique)

def save(p,data):
    with tempfile.NamedTemporaryFile(dir=p.parent,mode='w',delete=False) as f:
        json.dump(data,f,sort_keys=True,indent=2,allow_nan=False)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,p)

def index(job,plan):
    files={}
    for p in sorted(job.rglob('*')):
        rel=p.relative_to(job)
        if rel.parts[0]=='.private' or str(rel) in ('index.json',RETURN,RETURN+'.sha256'):
            continue
        require(not p.is_symlink(),f'linked output {p}')
        if p.is_dir():
            continue
        require(p.is_file() and p.stat().st_nlink==1,f'unexpected member {rel}')
        files[str(rel)]=digest(p)
    return dict(schema_version=1,job_id=plan['job_id'],plan_sha256=plan['plan_sha256'],
                source_commit=SOURCE_COMMIT,package_sha256=digest(APP),
                slots=[s['slot'] for s in plan['slots']],files=files)

def seal(job,plan):
    arc=job/RETURN
    require(not arc.exists(),'sealed return already exists')
    data=index(job,plan)
    save(job/'index.json',data)
    with tempfile.NamedTemporaryFile(dir=job.parent,delete=False) as f:
        tmp=Path(f.name)
        with tarfile.open(fileobj=f,mode='w:gz',format=tarfile.USTAR_FORMAT) as tar:
            for name in ['index.json',*data['files']]:
                tar.add(job/name,arcname=name,recursive=False)
    tmp.replace(arc)
    with tempfile.NamedTemporaryFile(dir=job.parent,mode='w',delete=False) as f:
        print(digest(arc)+'  '+RETURN,file=f)
    Path(f.name).replace(job/(RETURN+'.sha256'))
    print('Return:',arc,flush=True)
def extract(src,root,expected):
    require(re.fullmatch('[0-9a-f]{64}',expected) and digest(src)==expected,'return digest mismatch')
    dec=zlib.decompressobj(31)
    total=0
    with tempfile.TemporaryFile() as raw, src.open('rb') as f:
        while block:=f.read(65536):
            while block:
                piece=dec.decompress(block,2**20)
                require(not dec.unused_data,'extra gzip payload')
                total+=len(piece)
                require(total<=1024**3,'return exceeds 1 GiB')
                raw.write(piece)
                block=dec.unconsumed_tail
        require(dec.eof and total%10240==0,'truncated return')
        raw.seek(0)
        seen=set()
        cursor=0
        with tarfile.open(fileobj=raw,mode='r:') as tar:
            for m in tar:
                p=Path(m.name)
                require(m.offset==cursor and m.offset_data==cursor+512 and m.type==tarfile.REGTYPE
                        and not m.linkname and not m.pax_headers and not m.sparse and 0<=m.size<=1024**3
                        and not p.is_absolute() and m.name==str(p) and '..' not in p.parts
                        and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]*',m.name)
                        and m.name not in seen and len(seen)<4096
                        and m.name not in (RETURN,RETURN+'.sha256'),'invalid return member')
                seen.add(m.name)
                target=root/p
                target.parent.mkdir(parents=True,exist_ok=True)
                with tar.extractfile(m) as data,target.open('xb') as out:
                    while part:=data.read(1048576):
                        out.write(part)
                cursor=m.offset_data+((m.size+511)//512)*512
        raw.seek(cursor)
        require(1024<=total-cursor<11264 and not any(raw.read(11264)),'invalid tar footer')
    require('index.json' in seen and seen==set(read(root/'index.json')['files'])|{'index.json'},'member coverage differs')

def check_plan(plan):
    require(plan['package_sha256']==digest(APP) and plan['source_commit']==SOURCE_COMMIT,
            'different executable or source')
    n_plan.validate(plan)

def same(x,y):
    return json.dumps(x,sort_keys=True,allow_nan=False)==json.dumps(y,sort_keys=True,allow_nan=False)

def review(root,slot=None):
    import n_review
    plan=read(root/'plan.json')
    check_plan(plan)
    require(same(read(root/'index.json'),index(root,plan)),'changed return inventory')
    known=set('plan.json admission.json status.json environment.json events.jsonl ownership.jsonl cleanup.json host.json controls/results.json review.json'.split())
    for cfg in plan['slots']:
        known.add('inventories/admit-'+cfg['slot']+'.json')
        for filename in ('manifest.json','blinded-verdicts.json','sealed-references.json','evidence.tar.gz','multipass.log','diagnostic.log'):
            known.add(cfg['evidence_path']+'/'+filename)
    for phase in ('initial','after-removal','replacement','restored'):
        known.add('inventories/'+phase+'.json')
    require(set(read(root/'index.json')['files'])<=known,'unexpected indexed file')
    env=read(root/'environment.json')
    require(all(same(env[k],plan[k]) for k in ('inventory','source_commit','package_sha256')),
            'environment and plan differ')
    if slot:
        require(slot in [x['slot'] for x in plan['slots']],'unknown slot')
        return n_review.check(root,plan,slot)
    import n_host
    n_host.verify(root,plan)
    result=n_review.check(root,plan)
    require(same(read(root/'review.json'),result) and same(read(root/'controls/results.json'),result['controls']),
            'replay differs from recorded findings')
    require(read(root/'status.json')['result']=='PASS','job was not successful')
    return result

@contextmanager
def authorised(log):
    for key in (ia.READ,ia.WRITE):
        os.environ.pop(key,None)
    channel=ia.start_channel(log)
    try:
        if channel:
            os.environ.update({ia.READ:str(channel.stdout.fileno()),ia.WRITE:str(channel.stdin.fileno())})
        yield
    finally:
        if channel:
            channel.stdin.close()
            channel.stdout.close()
            for key in (ia.READ,ia.WRITE):
                os.environ.pop(key,None)

def ledger(plan):
    folder=Path.home()/'.local/state/subnetn/cohorts'
    require(folder.resolve()==folder,'cohort ledger must be local and unlinked')
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    require(folder.stat().st_uid==os.getuid() and not folder.stat().st_mode&0o077,'unsafe cohort ledger')
    return folder/plan['request']['cohort']

def reserve(request):
    plan=n_plan.create(request,digest(APP))
    check_plan(plan)
    job=Path(plan['request']['job_root'])
    with ledger(plan).open('x') as f:
        print(plan['plan_sha256'],file=f)
    job.mkdir(mode=0o700)
    save(job/'plan.json',plan)
    save(job/'environment.json',dict(platform=platform.platform(),python=sys.version,host_checks=n_plan.AUDIT,
         source_commit=SOURCE_COMMIT,package_sha256=digest(APP),inventory=plan['inventory']))
    save(job/'status.json',dict(state='PLANNED',last_progress=stamp(),slots={}))
    return job

def local_plan(job):
    require(job.resolve()==job and job.is_relative_to(Path.home()) and job.stat().st_uid==os.getuid()
            and not job.stat().st_mode&0o077,'unsafe job directory')
    plan=read(job/'plan.json')
    check_plan(plan)
    require(plan['request']['job_root']==str(job) and ledger(plan).read_text().strip()==plan['plan_sha256'],
            'job identity or ledger mismatch')
    return plan

def worker(job,recovery=False):
    import n_host
    plan=local_plan(job)
    status=read(job/'status.json')
    require(not (job/'.private').is_symlink(),'linked private directory')
    if not recovery:
        require(status['state']=='PLANNED' and not (job/'events.jsonl').exists(),'job already started')
    else:
        require(status.get('result')!='PASS' and status['state']!='PLANNED','nothing to recover')
    events=job/'events.jsonl'
    seq=len(events.read_text().splitlines()) if events.exists() else 0
    status.update(started_utc=stamp(),deadline_ns=time.monotonic_ns()+int((600 if recovery else 5400)*1e9))
    def emit(event,**fields):
        nonlocal seq
        seq+=1
        now=stamp()
        row=dict(fields,event=event,seq=seq,utc=now,monotonic_ns=time.monotonic_ns())
        with events.open('a') as f:
            print(json.dumps(row,sort_keys=True,allow_nan=False),file=f,flush=True)
            os.fsync(f.fileno())
        if fields.get('slot'):
            status['slots'][fields['slot']]=fields.get('state',event)
        status.update(state='RUNNING',pid=os.getpid(),last_progress=now,phase=event)
        save(job/'status.json',status)
        print(now,event,fields.get('slot',''),flush=True)
    if recovery:
        prior=job/'.private'/('before-recovery-'+secrets.token_hex(6))
        prior.mkdir(parents=True,exist_ok=False)
        for name in (RETURN,RETURN+'.sha256','index.json','status.json','host.json','cleanup.json','events.jsonl','ownership.jsonl'):
            p=job/name
            if p.is_file():
                (prior/name).write_bytes(p.read_bytes())
                if name in (RETURN,RETURN+'.sha256','index.json'):
                    p.unlink()
    outcome='FAIL'
    detail=''
    try:
        if recovery:
            n_host.recover(job,plan,emit)
            outcome='RECOVERED'
        else:
            n_host.run(job,plan,emit)
            import n_review
            n_host.verify(job,plan)
            n_review.prepare(job,plan)
            data=n_review.check(job,plan)
            (job/'controls').mkdir(exist_ok=True)
            save(job/'controls/results.json',data['controls'])
            save(job/'review.json',data)
            outcome='PASS'
    except (Exception,KeyboardInterrupt) as exc:
        detail=f'{type(exc).__name__}: {exc}'
        print(detail,flush=True)
    status.update(state='FINISHED',result=outcome,detail=detail,finished_utc=stamp())
    save(job/'status.json',status)
    seal(job,plan)
    return 0 if outcome in ('PASS','RECOVERED') else 1

def watch(job):
    marker=job/(RETURN+'.sha256')
    start=time.monotonic()
    while True:
        state=read(job/'status.json')
        print(json.dumps(state,sort_keys=True),flush=True)
        if marker.exists() and marker.stat().st_size:
            sha=digest(job/RETURN)
            require(marker.read_text().strip()==sha+'  '+RETURN,'checksum failure')
            print('SHA-256',sha,'\nAttach:',job/RETURN,flush=True)
            return 0 if state.get('result')=='PASS' else 1
        pid=int((job/'.private/pid').read_text())
        proc=Path('/proc')/str(pid)/'cmdline'
        try:
            args=proc.read_bytes().rstrip(b'\0').split(b'\0')
        except FileNotFoundError:
            args=[]
        if args[1:]!=[b'-IB',os.fsencode(APP),b'_worker',os.fsencode(job)]:
            if marker.exists() and marker.stat().st_size:
                continue
            raise RuntimeError('Worker exited without return. Preserve the job and check .private/runner.log')
        age=time.time()-(job/'status.json').stat().st_mtime
        if age>660:
            print('No new journal event for',int(age),'seconds. Check log. Do not restart.',flush=True)
        require(time.monotonic()-start<6300,'Monitor deadline reached. Inspect status before recovery.')
        time.sleep(60)

def spawn(job):
    local_plan(job)
    private=job/'.private'
    private.mkdir(mode=0o700,exist_ok=True)
    require(not private.is_symlink() and read(job/'status.json')['state']=='PLANNED','invalid start')
    with (private/'runner.log').open('x') as log:
        proc=subprocess.Popen([sys.executable,'-IB',str(APP),'_worker',str(job)],
                pass_fds=ia.channel_fds(),stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                start_new_session=True)
    (private/'pid').write_text(str(proc.pid))
    print('Background PID',proc.pid,'\nLog:',private/'runner.log','\nStatus:',job/'status.json',
          '\nReturn:',job/RETURN,'\nMaximum live + cleanup: 100 min',flush=True)

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='cmd',required=True)
    launch=sub.add_parser('start')
    launch.add_argument('work',type=Path,help='fresh private existing work directory')
    launch.add_argument('--watch',action='store_true')
    p=sub.add_parser('plan')
    p.add_argument('request',type=Path)
    p.add_argument('--inventory',type=Path)
    for name in ['run','_worker','status','watch','recover']:
        sub.add_parser(name).add_argument('job',type=Path)
    for name in ['review','review-slot']:
        p=sub.add_parser(name)
        p.add_argument('archive',type=Path)
        p.add_argument('sha256')
        if name=='review-slot':
            p.add_argument('slot')
    a=parser.parse_args()
    if hasattr(a,'job'):
        a.job=a.job.absolute()
    if a.cmd in ('review','review-slot'):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            extract(a.archive,root,a.sha256)
            print(json.dumps(review(root,getattr(a,'slot',None)),sort_keys=True,indent=2))
        return 0
    if a.cmd=='status':
        print(json.dumps(read(a.job/'status.json'),indent=2))
        return 0
    if a.cmd=='watch':
        return watch(a.job)
    if a.cmd=='plan' and a.inventory:
        print(json.dumps(n_plan.offline(read(a.request),read(a.inventory),digest(APP)),indent=2))
        return 0
    require(os.geteuid()!=0,'run as ordinary Ubuntu operator')
    if a.cmd=='_worker':
        with operator_lock():
            return worker(a.job)
    with authorised(sys.stderr):
        if a.cmd=='recover':
            with operator_lock():
                return worker(a.job,True)
        if a.cmd in ('start','plan'):
            if a.cmd=='start':
                work=a.work.absolute()
                require(work.resolve()==work and work.is_relative_to(Path.home()) and
                        work.stat().st_uid==os.getuid() and not work.stat().st_mode&0o077,
                        'need private directory under home')
                request=dict(schema_version=1,cohort='g'+secrets.token_hex(5),mode='graduation',
                             pool='172.27.224.0/19',n=3,job_root=str(work/'job'))
            else:
                request=read(a.request)
            with operator_lock():
                try:
                    job=reserve(request)
                except n_plan.Blocked as exc:
                    if a.cmd=='start':
                        save(work/('refusal-'+request['cohort']+'.json'),exc.receipt)
                    raise
                plan=read(job/'plan.json')
                print(json.dumps({k:plan[k] for k in ['admission','slots','plan_sha256']},indent=2),flush=True)
                print('Plan:',job/'plan.json',flush=True)
            if a.cmd=='plan':
                return 0
        else:
            job=a.job.absolute()
        spawn(job)
    if a.cmd=='start' and a.watch:
        return watch(job)
    return 0

def entry():
    try:
        return main()
    except n_plan.Blocked as e:
        print(json.dumps(e.receipt,indent=2),file=sys.stderr)
        return 2
    except (Exception,KeyboardInterrupt) as e:
        print(type(e).__name__,str(e),file=sys.stderr)
        return 1
