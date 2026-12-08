"""One exact AI03 deadline overlay + current exact TS consumer LAB.
No previous suite or residual replay test runs. Reuse existing pinned base
extraction and byte checks from old exact joint scope; new server is not old.
"""
import hashlib,os,pathlib,re,subprocess,sys,shutil,tempfile
root=pathlib.Path(sys.argv[1]).resolve();owner=pathlib.Path(sys.argv[2]).resolve()
consumer=pathlib.Path(sys.argv[3]).resolve()
fixtures=root/'test/ai02/fixtures'
wire=fixtures/'ai03-writer-evidence-exact';delta=fixtures/'ai03-deadline-exact'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def git(*args):return subprocess.check_output(['git','-C',str(consumer),*args],text=True).strip()
assert git('rev-parse','HEAD')=='23f76751f281c29d178205ba1d9b9a8520e84784'
assert git('status','--porcelain','--untracked-files=no')==''
for path,pin in [('src/security/recovery-provider-runtime-admission.ts','797169eeaceb78c8e94ac7e65be597cd5105cb3e'),('src/security/recovery-r5-runtime-composition.ts','a07736aa7baede5e928213bd3a038ce08f8536d5'),('src/security/installer-observer-correspondence.ts','8f8d761eb663d6c1255cb568ceedcf28b83d1387')]:assert git('hash-object',path)==pin,path
def read_delta_pins(folder,blob,count):
    # Strict two-field parsing, verify manifest object and every source.
    manifest=folder/'DELTA-SHA256.txt'
    assert subprocess.check_output(['git','-C',str(root),'hash-object',str(manifest)],text=True).strip()==blob
    seen=set();out=[]
    for line in manifest.read_bytes().splitlines():
        m=re.fullmatch(rb'([0-9a-f]{64})\s+([a-z0-9_.-]+\.(?:py|mjs))',line.strip())
        assert m,repr(line)
        digest,name=(x.decode('ascii') for x in m.groups())
        assert name not in seen,name
        seen.add(name);out.append((digest,name))
    assert len(out)==count
    return out
with tempfile.TemporaryDirectory(prefix='nx-deadline-exact-') as d:
    work=pathlib.Path(d);base=work/'r9';base.mkdir();overlay=work/'wire';overlay.mkdir();latest=work/'deadline';latest.mkdir()
    subprocess.run([sys.executable,str(owner/'test/ai01/r9-rollback-exact-provider.py'),str(consumer),str(base)],check=True)
    # Read the exact previously accepted manifest from the pinned consumer
    # Git object, not a runner workspace text projection.
    pin_path='test/ai02/fixtures/ai03-writer-evidence-exact/BASE-R9-PYTHON-SHA256.txt'
    assert git('rev-parse','HEAD:'+pin_path)=='74e9b8f4df2be5964b09fc62af6bf95fb11f73c6'
    raw=subprocess.check_output(['git','-C',str(consumer),'cat-file','blob','74e9b8f4df2be5964b09fc62af6bf95fb11f73c6'])
    pins={}
    for line in raw.splitlines():
        m=re.fullmatch(rb'([0-9a-f]{64})\s+([a-z0-9_]+\.py)',line.strip())
        assert m,repr(line)
        digest,name=(x.decode('ascii') for x in m.groups())
        assert name not in pins,name
        pins[name]=digest
    assert len(pins)==38
    existing=list(base.glob('*.py'))
    for f in existing:assert f.name in pins and sha(f)==pins[f.name],f.name
    print(f'NX_BASE_R9_EXTRACTED_PYTHON_ZIP_MATCH {len(existing)}/{len(existing)} PASS',flush=True)
    for digest,name in read_delta_pins(wire,'2fb63e6c7ab1631dcc79694528fc39af307eccb1',7):
        assert sha(wire/name)==digest,name;shutil.copyfile(wire/name,overlay/name)
    previous=fixtures/'ai03-observer-exact/test_installer_correspondence_observer.py'
    assert sha(previous)=='9c15f85ce885e4d70769ff6406c952ef17529f81312faf1c9882cc0d62a79586'
    shutil.copyfile(previous,overlay/previous.name)
    for digest,name in read_delta_pins(delta,'0e537356bd56e7485c182387c87c29e56b2ea1e8',6):
        assert sha(delta/name)==digest,name;shutil.copyfile(delta/name,latest/name)
    # Node carrier is unchanged from prior archive, verify against new archive pin.
    node=overlay/'test-observer-writer-client.mjs'
    assert sha(node)=='29de172be0969fcda36fc379023dba1c99285c8bc99f693cf1332fbb27cb2f26'
    shutil.copyfile(node,latest/node.name)
    # Exact source verified first; only the disposable test HEAD pin changes.
    p=latest/'test_observer_writer_wire.py'
    raw=p.read_bytes()
    assert raw.count(b'e0f2384da3a9345cec02105d1259efa8e1cdba39')==1
    assert raw.count(b'9e7c69f8476b6e13c5f8df37e580570a2c54e0a7')==1
    p.write_bytes(raw.replace(b'e0f2384da3a9345cec02105d1259efa8e1cdba39',b'23f76751f281c29d178205ba1d9b9a8520e84784').replace(b'9e7c69f8476b6e13c5f8df37e580570a2c54e0a7',b'797169eeaceb78c8e94ac7e65be597cd5105cb3e'))
    print('NX_CARRIER_HEAD_AND_RUNTIME_PIN_ONLY e0f2384d -> 23f76751 / 9e7c69f8 -> 797169ee',flush=True)
    env={**os.environ,'PYTHONPATH':os.pathsep.join(map(str,[latest,overlay,base])),'NX_EXACT_CHECKOUT':str(consumer)}
    print('NX_DEADLINE_OVERLAY_EXACT_6_FILES_PLUS_UNCHANGED_NODE PASS',flush=True)
    subprocess.run([sys.executable,str(p),'test_new_wire_node_actual_server'],env=env,check=True)
