"""Exact R9 source overlay for acceptance only, no provider implementation edits."""
import sys,re,hashlib,subprocess
from pathlib import Path
repo=Path(sys.argv[1]);out=Path(sys.argv[2])
subprocess.run([sys.executable,str(Path(__file__).with_name('r8-exact-provider.py')),str(repo),str(out)],check=True)
root=Path(__file__).resolve().parents[2]
raw=subprocess.check_output(['git','-C',str(root),'show','HEAD:test/ai01/fixtures/ai03-r9-effect-exact-overlay.txt'])
pins={
 'binding.py':'538b4a245551c21223a95f4c02706bb30322bdedeb1c34431f6aa6ef603a492e',
 'checkpoint_adapter.py':'d0fd89a9df07eface6301837f9b6c78403e34607218a355dbb35fc967aeda94f',
 'durable_operations.py':'f67cae1d55a9eeec267bad0ab29e6fadb3a51cfeac821fa3c69b96982af19640',
 'effect_supervisor_adapter.py':'c02e56a03c421f85b4fe872945688741a974458672b1857f02af84bed4c5a8a3',
 'historical_writer.py':'3453e3b6c39ab57369df54f951e41cdf1452fbd45056ba9944921cbab8ca2da3',
 'multi_device.py':'dcc607dd96e6c46d62a8f4f561ac980363a4d8cf0257b00682eb497a9d464728',
 'ordinary_effect.py':'6dd163676742e0fa175dadd95b29330a3613c9738a69c11d556d497253f993c7',
 'provider.py':'6d11b005df7f9302431d5c21281bb547ae1912a05c23dd79281f626ffcd7d796',
 'serve.py':'cf4177d8eaaa37cdcff05d1e582c650756b984c617e0dbd5d8cddcf277c89963'}
seen=set();pos=0
while pos<len(raw):
    m=re.match(rb'===== FILE ([a-z0-9_]+[.]py) \\| bytes=(\\d+) \\| SHA256=([0-9a-f]{64}) =====\\n',raw[pos:])
    assert m
    n=m[1].decode();start=pos+m.end();end=start+int(m[2]);b=raw[start:end]
    assert n in pins and n not in seen and len(b)==int(m[2]) and raw[end:end+1]==b'\\n'
    assert hashlib.sha256(b).hexdigest()==m[3].decode()==pins[n],n
    (out/n).write_bytes(b);seen.add(n);pos=end+1
assert seen==set(pins)
print('NX_R9_EXACT_OVERLAY 9/9 PASS')
