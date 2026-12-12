"""Read tracked files at HEAD, ignoring working tree edits."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
from zipfile import ZipFile, ZipInfo

ROOT=Path(__file__).resolve().parents[1]

def git(*args):
    return subprocess.check_output(['git','-C',str(ROOT),*args])

def pack(files):
    out=BytesIO()
    with ZipFile(out,'w') as z:
        for name,data in sorted(files.items()):
            item=ZipInfo(name)
            item.create_system=3
            item.external_attr=0o100600<<16
            z.writestr(item,data)
    return out.getvalue()

def sha(data):
    return sha256(data).hexdigest()

def build():
    rev=git('rev-parse','HEAD').decode().strip()
    paths=git('ls-tree','-r','--name-only',rev).decode().splitlines()
    def get(name):
        return git('show',rev+':'+name)
    app={'__main__.py':b'import n_cli\nraise SystemExit(n_cli.entry())\n',
         'build_info.py':f'SOURCE_COMMIT = {rev!r}\n'.encode(),
         'baseline_review.py':get('source/handoff/review.py'),
         'vm.py':get('source/appliance/vm.py')}
    for folder,names in [('subnetone','preflight inventory_access docker_snapshot'),
                         ('subnettwo','paired_preflight live_overlap diag_guest diag_review')]:
        for name in names.split():
            app[name+'.py']=get(folder+'/'+name+'.py')
    release={}
    for path in paths:
        if path.startswith('source/appliance/lab/'):
            app[path.removeprefix('source/appliance/')]=get(path)
        if path.startswith('subnetn/'):
            name=path[8:]
            if name.startswith('n_') and name.endswith('.py'):
                app[name]=get(path)
            if name.startswith('examples/') or name.endswith(('.md','.json')):
                release[name]=get(path)
    assert sha(release['N-MATRIX.md'])=='073a974fcc1b6568c710216ad81c3b2b4cc0e374febfb9ed5ce7e01727f1d323'
    release['SubNetN.pyz']=pack(app)
    meta=dict(version='0.1.0-rc2',source_commit=rev,tree=git('rev-parse',rev+'^{tree}').decode().strip(),
              baseline='dd4c03b50fd1f50bc1090ea11664d14c1eb6ff17',python='3.12',python_dependencies=[],
              members={name:sha(data) for name,data in sorted(app.items())})
    release['manifest.json']=(json.dumps(meta,sort_keys=True,indent=2)+'\n').encode()
    release['SHA256SUMS']=''.join(f'{sha(data)}  {name}\n' for name,data in sorted(release.items())).encode()
    return pack(release)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('zip',type=Path)
    target=parser.parse_args().zip
    blob=build()
    with target.open('xb') as f:
        f.write(blob)
    print(sha(blob),target)
