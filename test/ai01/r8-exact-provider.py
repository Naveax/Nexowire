"""Acceptance-only R8 provider extraction; exact AI02 carrier, no overlay edits."""
import sys,re,hashlib,subprocess
from pathlib import Path
repo=Path(sys.argv[1]);out=Path(sys.argv[2])
pins=[('ai03-r5-signer-exact.txt','9fbd077f3e6107ce1fd3cc6e3a47ee837926a1df',18),
 ('ai03-r6-historical-overlay.txt','8a3db73492f1647ff312ed954794a260dc958f25',9),
 ('ai03-r7-reboot-overlay.txt','67a87724e3da785ab301904670da3c468ee5c02f',4),
 ('ai03-r8-reboot-overlay.txt','99080677d872eeb59cb501f493b950548addb430',3)]
def blob(name,pin):
    path='test/ai02/fixtures/'+name
    assert subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD:'+path],text=True).strip()==pin
    return subprocess.check_output(['git','-C',str(repo),'cat-file','blob',pin])
for name,pin,count in pins:
    raw=blob(name,pin);pos=0;names=set()
    while pos<len(raw):
        m=re.match(rb'===== FILE ([a-z0-9_]+[.](?:py|txt)) \| bytes=(\d+) \| SHA256=([0-9a-f]{64}) =====\n',raw[pos:])
        assert m;n=m[1].decode();start=pos+m.end();end=start+int(m[2]);b=raw[start:end]
        assert n not in names and len(b)==int(m[2]) and hashlib.sha256(b).hexdigest()==m[3].decode() and raw[end:end+1]==b'\n'
        (out/n).write_bytes(b);names.add(n);pos=end+1
    assert len(names)==count
    print(f'NX_R8_EXACT {name} {count}/{count} PASS')
(out/'test_r5_multi_device.py').write_bytes(blob('ai03-r5-multi-exact.py','8813b188c6176b8daa25df9cbbd99d31bc05ec18'))
for name,want in {'durable_operations.py':'1f5ca67253501b2a94bfda5aa84cee9a6ef95776a5e59722db2a2f5e4875e982','multi_device.py':'696af25d9ea8468d0794c8aca42bd71f4d1379cae599d0e7380d103b997bf6e2','reboot_registration.py':'60889b3f35bb12981c10eb50099a1cb3f1028e8e4219359ec2ee675b9b14a571','test_r8_recovery.py':'10f0b5e551af9b8b293b7fec41ac1f77ca50c79b394d269930ed274a1ae73f0b'}.items():
    assert hashlib.sha256((out/name).read_bytes()).hexdigest()==want,name
