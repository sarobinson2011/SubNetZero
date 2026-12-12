"""Offline staging and controls with the two previous live HTTP/SQL captures."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

kit, archive = [Path(x).resolve() for x in sys.argv[1:]]
assert hashlib.sha256(archive.read_bytes()).hexdigest()=='1174d5a71b92922485c5fa0573b30a962831263f7e268e1404ea0388bd9663e2'
sys.path.insert(0,str(kit))
sys.argv[0]=str(kit)
import diag_review as review
os.umask(0o077)
with tarfile.open(archive) as old, tempfile.TemporaryDirectory() as tmp:
    configs=[row['effective'] for row in json.load(old.extractfile('status.json'))['configs']]
    for config,other in zip(configs,reversed(configs)):
        name=config['lab_id']
        root=Path(tmp)/name
        tree=root/'tree'
        reviewer,stamp=review.load_reviewer(tree,config)
        source=root/'previous.tar.gz'
        source.write_bytes(old.extractfile(name+'/guest-evidence.tar.gz').read())
        output=review.unpack(source,root)
        review.manifest(root,output/'SHA256SUMS',output)
        review.bind(tree,config)
        try:
            review.bind(tree,other)
        except ValueError:
            pass
        else:
            raise AssertionError('Swap accepted')
        workload=tree/'diagnostic-kit'
        for folder,manifest in [(tree,'SHA256SUMS'),(workload,'KIT-SHA256SUMS'),(workload/'vn-lab','SHA256SUMS')]:
            subprocess.run(['sha256sum','--quiet','-c',manifest],cwd=folder,check=True)
        subprocess.run([sys.executable,'-B','-c',"""
import run, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as d:
    run.labtools.stage_lab(run.KIT/'vn-lab',Path(d))
"""],cwd=workload,check=True,stdout=subprocess.DEVNULL)
        capture=next(output.rglob('capture.pcap'))
        frames=reviewer.tool('verify_dns').decode_pcap(capture)
        assert any(reviewer.target_packet(p) for p in frames)
        folder=root/'shared-cases/case-01'
        folder.mkdir(parents=True)
        subprocess.run([sys.executable,'-B','-c',"""
import sys
from pathlib import Path
from tools import assemble as a
endian, frames=a._read_capture(Path(sys.argv[1]))
a._write_capture(Path(sys.argv[2]),endian,[frames,a._shift_frames(frames,0,True)])
""",str(capture),str(folder/'shared.pcap')],cwd=workload,check=True)
        (root/'private').mkdir()
        for path,row in [('verdicts.json',dict(verdict='healthy',reason='unit fixture',references=['packet:1'])),
                         ('private/answer-key.json',dict(expected='healthy')),
                         ('private/reference-key.json',dict(allowed_references=['packet:1'],required_references=[['packet:1']]))]:
            (root/path).write_text(json.dumps(dict.fromkeys(sorted(review.CASES),row)))
        print(name,stamp,'control fixture',review.control(root,reviewer))
        capture.write_bytes(b'changed')
        try:
            review.manifest(root,output/'SHA256SUMS',output)
        except ValueError:
            pass
        else:
            raise AssertionError('Modified capture accepted')
