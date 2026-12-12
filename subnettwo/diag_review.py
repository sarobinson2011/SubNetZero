"""Replay fresh evidence using only code from the operator's pinned zipapp."""
import importlib.util
import json
from pathlib import Path
import sys
import tarfile
import tempfile
from zipfile import ZipFile
from baseline_review import CASES, check_diagnosis, digest, require, read_json
import diag_guest
from live_overlap import ITEMS
import paired_preflight

PARENTS = {
    'two-a':'834c79e4fdd8817ad4fef37b2558bb4afe736bcef873a5793e5ed0fdd70f55c7',
    'two-b':'2b85f4187e75f094d16a3429d1d5d0f5a9c19388b8c3721b3c955a0d810e4994',
}

def check_parent(config):
    path='/home/steve/subnettwo-preflight.XFPoRupB/live-evidence/'+config['run_id']
    require(paired_preflight.digest(dict(config,evidence_path=path))==PARENTS[config['lab_id']],
            'Configuration outside accepted preflight')


def unpack(archive, root):
    with tarfile.open(archive, 'r:gz') as stream:
        seen=set()
        total=0
        for member in stream:
            path=Path(member.name)
            require(path.parts[:1]==('output',) and '..' not in path.parts and path not in seen,
                    'Invalid or duplicate evidence path')
            seen.add(path)
            if member.isdir():
                continue
            total+=member.size
            require(member.isfile() and total<=1024**3, 'Unexpected evidence type or size')
            target=root/path
            target.parent.mkdir(parents=True,exist_ok=True)
            with target.open('xb') as out:
                out.write(stream.extractfile(member).read())
    return root/'output'

def manifest(base, name, tree):
    paths=sorted(p for p in tree.rglob('*') if p.is_file() and p!=name)
    expected={f'{digest(p)}  {p.relative_to(base)}' for p in paths}
    lines=name.read_text().splitlines()
    require(expected and len(lines)==len(expected) and set(lines)==expected,
            f'Incomplete or changed manifest {name.name}')

def bind(output,config):
    require(read_json(output/'identity.json')==config,'Wrong evidence owner')

def load_reviewer(tree,config):
    check_parent(config)
    with ZipFile(Path(sys.argv[0]).resolve()) as package:
        for item in package.namelist():
            if item.startswith('lab/'):
                p=tree/item[4:]
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes(package.read(item))
    diag_guest.render(tree,config)
    kit=tree/'diagnostic-kit'
    spec=importlib.util.spec_from_file_location('local_reviewer',kit/'tools/reviewer.py')
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module,digest(kit/'KIT-SHA256SUMS')

def grade(row,answer,policy):
    refs=set(row['references'])
    return (row['verdict']==answer['expected'] and bool(row['reason'])
            and refs.issubset(policy['allowed_references'])
            and all(refs.intersection(group) for group in policy['required_references']))

def control(data,reviewer):
    verdicts=read_json(data/'verdicts.json')
    answers=read_json(data/'private/answer-key.json')
    policies=read_json(data/'private/reference-key.json')
    def failed():
        return sorted(k for k in CASES if not grade(verdicts[k],answers[k],policies[k]))
    require(not failed(),'Invalid positive control')
    packets=reviewer.tool('verify_dns').decode_pcap(data/'shared-cases/case-01/shared.pcap')
    citation=next((f'packet:{p.number}' for p in packets
                   if (p.source[0].startswith('172.29.') or p.source[0]=='127.0.0.2')
                   and not reviewer.target_packet(p)
                   and f'packet:{p.number}' not in policies['case-01']['allowed_references']),None)
    require(citation,'No ineligible neighbour packet')
    verdicts['case-01']['references'].append(citation)
    require(failed()==['case-01'],'Wrong citation was accepted')
    return {'case':'case-01','citation':citation,'mutated_score':11}

def check(job,configs):
    require([c['lab_id'] for c in configs]==['two-a','two-b'],'Unexpected labs')
    results={}
    with tempfile.TemporaryDirectory() as tmp:
        for config,peer in zip(configs,reversed(configs)):
            lab=config['lab_id']
            evidence=Path(job)/lab/'evidence.tar.gz'
            root=Path(tmp).resolve()/lab
            output=unpack(evidence,root)
            manifest(root,output/'SHA256SUMS',output)
            bind(output,config)
            try:
                bind(output,peer)
            except ValueError as exc:
                require(str(exc)=='Wrong evidence owner','Unexpected swap rejection')
            else:
                raise ValueError('Swapped evidence accepted')
            require((output/'guest-exit-code').read_text().strip()=='0'
                    and (output/'result.txt').read_text().strip()=='GUEST DIAGNOSTIC PASS',
                    f'{lab} guest failed')
            data=output/'diagnostic'
            require((output/'diag-progress').read_text().splitlines()==sorted(CASES),
                    'Incomplete guest progress')
            milestones={'case-01':'ready'}
            if lab=='two-b':
                milestones['case-06']='mid'
            for case,phase in milestones.items():
                snapshot=read_json(data/'private/raw/private'/case/'barrier.json')
                require(snapshot['phase']==phase and snapshot['path']=='items'
                        and snapshot['status']==200 and snapshot['body']==ITEMS
                        and snapshot['started']<=snapshot['ended'], 'Bad barrier observation')
            manifest(data,data/'REVIEW-SHA256SUMS',data/'shared-cases')
            reviewer,kit=load_reviewer(root/'trusted',config)
            require(read_json(data/'provenance.json')['kit_sha256']==kit,'Kit digest mismatch')
            proof=digest(data/'REVIEW-SHA256SUMS')
            score=check_diagnosis(data,{'proof_sha256':proof},reviewer,False)
            results[lab]={**score,'proof_sha256':proof,'archive_sha256':digest(evidence),
                          'rejected_as':peer['lab_id'],'negative_control':control(data,reviewer)}
        require(results['two-a']['proof_sha256']!=results['two-b']['proof_sha256'],
                'Identical evidence in both labs')
    return results
