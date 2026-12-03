"""Extract exact AI02-carried provider blobs, verifying R6 changed bytes.
Acceptance-only. No fallback download, overlay modification or fixture signing."""
import hashlib,re,subprocess,sys
from pathlib import Path
repo=Path(sys.argv[1]);out=Path(sys.argv[2])
pins={'ai03-r5-signer-exact.txt':('9fbd077f3e6107ce1fd3cc6e3a47ee837926a1df',18),
      'ai03-r6-historical-overlay.txt':('8a3db73492f1647ff312ed954794a260dc958f25',9)}
r6={
'binding.py':'41463064025553532f3343ffd4f8b0cca42d7b0c906b93db9e46c49908821602',
'checkpoint_adapter.py':'92462a5f01167c005de191e9cf46e293a73aacfe31fd3c54db575bbc58f1d39f',
'durable_operations.py':'4157dfd49a4e8496a28fe43f2cd71560333b8e8d599073ef0945b348f9327a9f',
'historical_writer.py':'91c5fa953287e87d8aed2a738206991337221ffe77bf3da7f158c15bf46593c5',
'multi_device.py':'622f6b3f97ee83440c3411cb8110830467de115568469e30409b3d5f9cf640ae',
'pending_job_boundary.py':'dfda6edc9a5ee5e7f1c3b58cdc38dd97ae2dd8894c111288d57b580c73f1ea1a',
'pending_job_service.py':'594bf83dbb14a8e97956edd3b53713b2eedd29ed2d9b33dfdc2227bd4bcf1272',
'provider.py':'bf7310e1690238bda260b1728297218646364287e83ee98038d92231d3400d20',
'test_r6_historical_writer.py':'f9cd246321c8aceac5e8d2c77eb0c9e3b3740d0d2faab2948e2a3fdd9670650b'}
def blob(path,pin):
    got=subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD:'+path],text=True).strip()
    assert got==pin,(path,got,pin)
    return subprocess.check_output(['git','-C',str(repo),'cat-file','blob',pin])
for name,(pin,count) in pins.items():
    raw=blob('test/ai02/fixtures/'+name,pin);pos=0;names=set()
    while pos<len(raw):
        m=re.match(rb'===== FILE ([a-z0-9_]+[.](?:py|txt)) \| bytes=(\d+) \| SHA256=([0-9a-f]{64}) =====\n',raw[pos:])
        assert m
        n=m[1].decode();start=pos+m.end();end=start+int(m[2]);b=raw[start:end]
        assert n not in names and len(b)==int(m[2]) and hashlib.sha256(b).hexdigest()==m[3].decode() and raw[end:end+1]==b'\n'
        if name.endswith('overlay.txt'):assert r6[n]==m[3].decode()
        (out/n).write_bytes(b);names.add(n);pos=end+1
    assert len(names)==count
    if name.endswith('overlay.txt'):assert names==set(r6)
    print(f'NX_R6_EXACT {name} {count}/{count} PASS',flush=True)
(out/'test_r5_multi_device.py').write_bytes(blob('test/ai02/fixtures/ai03-r5-multi-exact.py','8813b188c6176b8daa25df9cbbd99d31bc05ec18'))
