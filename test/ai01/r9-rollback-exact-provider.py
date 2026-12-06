"""Exact R9 source overlay for acceptance only, no provider implementation edits."""
import sys,re,hashlib,subprocess
from pathlib import Path
repo=Path(sys.argv[1]);out=Path(sys.argv[2])
subprocess.run([sys.executable,str(Path(__file__).with_name('r9-exact-provider.py')),str(repo),str(out)],check=True)
root=Path(__file__).resolve().parents[2]
raw=subprocess.check_output(['git','-C',str(root),'show','HEAD:test/ai01/fixtures/ai03-r9-rollback-exact-overlay.txt'])
pins={
 'provider.py':'193fe3e8d677eeae77dcb062ae18cf47d58614a271acd7f6b5563326a85bbca3',
 'durable_operations.py':'2c065741dbabc2892ee65db497cf6df6ec93b1433a0da37013f97ec0c1b81236',
 'effect_supervisor_adapter.py':'ec03add804bd5c914d74cc6e53dd65ec02844c7a4586ac71740a6570ee3d7b3f',
 'historical_writer.py':'09b69e0f6d42b95d76eff51ce6e917c629e9fef9b53ef5f9585304ff13e77bba',
 'checkpoint_adapter.py':'aaa11540cb9aea7b930068abde352840485771f789a32796d11c36ef338459f0',
 'multi_device.py':'c73f2c74b8bf5ac59ece1186134ce71e541da6fda16cb010e202a90032bce649',
 'serve.py':'2cfea78e7964cb8c3f17d78dfce22b953f6a9aa4e990569f1edf618eedcb79a3',
 'installer_rollback.py':'dcfd4547423e966ffb754676fed1b3672a31e30e5000f00b3d333a481459340f'}
seen=set();pos=0
while pos<len(raw):
    m=re.match(rb'===== FILE ([a-z0-9_]+[.]py) \| bytes=(\d+) \| SHA256=([0-9a-f]{64}) =====\n',raw[pos:])
    assert m
    n=m[1].decode();start=pos+m.end();end=start+int(m[2]);b=raw[start:end]
    assert n in pins and n not in seen and len(b)==int(m[2]) and raw[end:end+1]==b'\n'
    assert hashlib.sha256(b).hexdigest()==m[3].decode()==pins[n],n
    (out/n).write_bytes(b);seen.add(n);pos=end+1
assert seen==set(pins)
print('NX_R9_ROLLBACK_EXACT_OVERLAY 8/8 PASS')
