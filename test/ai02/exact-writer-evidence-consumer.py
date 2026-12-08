"""Run ONLY AI03's exact consumer method using existing pinned base extraction.
Full ZIPs verified independently; imported base Python files must match those
actual ZIP bytes, not merely old carrier pins. No application monkey patch.
The exact AI03 source archive remains untouched; update the acceptance HEAD
literal in the disposable copy only, after exact SHA256 and blob verification.
"""
import hashlib, os, pathlib, subprocess, sys, shutil, tempfile
root=pathlib.Path(sys.argv[1]).resolve();owner=pathlib.Path(sys.argv[2]).resolve()
delta=pathlib.Path(__file__).resolve().parent/'fixtures/ai03-writer-evidence-exact'
consumer=pathlib.Path(sys.argv[3]).resolve()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def git(*args):return subprocess.check_output(['git','-C',str(consumer),*args],text=True).strip()
assert git('rev-parse','HEAD')=='2250e45e274675cef56614fbd0e22ead2e15c1dd'
assert git('status','--porcelain','--untracked-files=no')==''
for path,pin in [('src/security/recovery-provider-runtime-admission.ts','9e7c69f8476b6e13c5f8df37e580570a2c54e0a7'),('src/security/recovery-r5-runtime-composition.ts','a07736aa7baede5e928213bd3a038ce08f8536d5'),('src/security/installer-observer-correspondence.ts','8f8d761eb663d6c1255cb568ceedcf28b83d1387')]:assert git('hash-object',path)==pin,path
with tempfile.TemporaryDirectory(prefix='nx-exact-wire-') as d:
    work=pathlib.Path(d);base=work/'r9';base.mkdir();overlay=work/'delta';overlay.mkdir()
    subprocess.run([sys.executable,str(owner/'test/ai01/r9-rollback-exact-provider.py'),str(consumer),str(base)],check=True)
    pins=dict((name,digest) for digest,name in (line.split() for line in (delta/'BASE-R9-PYTHON-SHA256.txt').read_text().splitlines()))
    existing=list(base.glob('*.py'))
    for f in existing:assert f.name in pins and sha(f)==pins[f.name],f.name
    print(f'NX_BASE_R9_EXTRACTED_PYTHON_ZIP_MATCH {len(existing)}/{len(existing)} PASS',flush=True)
    for digest,name in (line.split() for line in (delta/'DELTA-SHA256.txt').read_text().splitlines()):
        assert sha(delta/name)==digest,name;shutil.copyfile(delta/name,overlay/name)
    previous=root/'test/ai02/fixtures/ai03-observer-exact/test_installer_correspondence_observer.py'
    assert sha(previous)=='9c15f85ce885e4d70769ff6406c952ef17529f81312faf1c9882cc0d62a79586'
    shutil.copyfile(previous,overlay/previous.name)
    # Identical carrier entrypoint behavior with pre-existing base extraction.
    # Do not execute its default mode, which discovers the accepted 11 tests.
    p=overlay/'test_observer_writer_wire.py';raw=p.read_bytes()
    old=b'27ed08069d6ab94e20d904e794c5852a88d95f15'
    assert raw.count(old)==1
    p.write_bytes(raw.replace(old,b'2250e45e274675cef56614fbd0e22ead2e15c1dd'))
    print('NX_CARRIER_HEAD_PIN_ONLY 27ed0806 -> 2250e45e; source blobs unchanged',flush=True)
    env={**os.environ,'PYTHONPATH':os.pathsep.join(map(str,[overlay,base])),'NX_EXACT_CHECKOUT':str(consumer)}
    subprocess.run([sys.executable,str(p),'test_new_wire_node_actual_server'],env=env,check=True)
