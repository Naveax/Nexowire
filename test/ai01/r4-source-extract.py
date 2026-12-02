# Acceptance only. Verify exact independent R4 hashes before importing.
import hashlib,re,sys
from pathlib import Path
pins={
'binding.py':'c01b96b52283056ac6049d07fc05109b1f08a17ce947e67d48cfb874262f61fc',
'checkpoint_adapter.py':'d2c7fe04f66bfd53eae153acaee7d9ed2ef3ad066b43f6f762516e33bc3f0491',
'checkpoint_recovery.py':'ed24cc57a3a97b5b3e620870bf2d53fcc0862731b5a55252f8b8acb3e877e065',
'durable_operations.py':'155a2c087e2add9c3c176854b0e256a9756f5cf211c0423ebcb4232061e6cd2f',
'external_checkpoint.py':'b37f28c8d89e83f689739891280963b538f6fdeeaa119cad1ea0cf93166fdc72',
'pending_job_readback.py':'c08d268248d1393d3c5daf0cfc3d9a6a09c89dd0fc503a1e201a15e71ed6e6a5',
'provider.py':'59e3d9c25d9a3faf7c5cb48a700530cee73f0d63450923222c6640557d30db2f',
'runtime_routes.py':'7a6b4f7bac91ec0e9071d2899ad53705024f424a04793220dc55c4cd77b64970',
'serve.py':'44cceb4dcdf57542c60d8546b94fb370000104cac717bbedf252dda04e4c37ee',
'test_external_checkpoint.py':'c74d5a5886359267b942ebc66d24d77bf7558e7538b67ac0818085af7c7773e8',
'test_provider.py':'fd8b529e8092231b6b002b2bfc6a09bc5af810130044e83c68778f6a761364f4',
'test_r4_durable.py':'ec3df4b4b1aaf3abc49024605e7038a21faebfd2c18195f1bd3be5e671922a8b',
'test_r4_runtime.py':'c9e8afb64ca3c34f210ce9bcad495db9b90f0696d671692b99bcc8b6f88a2b51',
}
out=Path(sys.argv[1]);seen=set()
for path in sys.argv[2:]:
    data=Path(path).read_bytes()
    for m in re.finditer(rb'^===== BEGIN FILE (.*?) \| (\d+) bytes \| SHA256 ([a-f0-9]{64}) =====\n',data,re.M):
        n=m[1].decode();b=data[m.end():m.end()+int(m[2])]
        assert n in pins and n not in seen and pins[n]==m[3].decode() and hashlib.sha256(b).hexdigest()==pins[n],n
        assert data[m.end()+len(b):].startswith(b'\n===== END FILE '+m[1]+b' ====='),n
        (out/n).write_bytes(b);seen.add(n);print('R4_EXACT '+n+' '+pins[n])
assert seen==set(pins)
