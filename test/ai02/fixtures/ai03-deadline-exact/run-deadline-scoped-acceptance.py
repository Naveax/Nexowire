#!/usr/bin/env python3
"""Apply the new additive overlay to the three verified previous archives.
AI02 owns the one joint exact consumer/server acceptance. No CI triggers.
No previous suite is invoked. --exact-checkout only runs the new union case.
"""
import argparse, hashlib, os, pathlib, subprocess, sys, tempfile, zipfile
PINS={
 'r9':'398a195ab7099c76056153e57b7993c5abf300432976d9ce29f048a26fc34383',
 'observer':'ab8b1e73b4ab9f84c5a9be130c896f9a7ee8c29a6dba10b7f942b30abe9212db',
 'wire':'c8330a8cfa741b069521177b76d62b127857b026b765999900973d464b47828b',
}
def extract(file,target,pin):
    if hashlib.sha256(file.read_bytes()).hexdigest()!=pin:raise SystemExit('BASE_PIN_DENIED')
    with zipfile.ZipFile(file) as z:
        names=z.namelist()
        if z.testzip() is not None or len(names)!=len(set(names)):raise SystemExit('BASE_CRC_DENIED')
        for n in names:
            p=pathlib.PurePosixPath(n)
            if p.is_absolute() or '..' in p.parts or '\\' in n or ((z.getinfo(n).external_attr>>16)&0o170000)==0o120000:raise SystemExit('BASE_PATH_DENIED')
        z.extractall(target)
p=argparse.ArgumentParser();p.add_argument('r9',type=pathlib.Path);p.add_argument('observer',type=pathlib.Path);p.add_argument('wire',type=pathlib.Path);p.add_argument('--exact-checkout',type=pathlib.Path);a=p.parse_args();delta=pathlib.Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(prefix='nx-observer-deadline-') as d:
    root=pathlib.Path(d)
    for n in PINS:extract(getattr(a,n),root/n,PINS[n])
    env={**os.environ,'PYTHONPATH':os.pathsep.join(map(str,[delta,root/'wire',root/'observer',root/'r9']))};env.pop('NX_EXACT_CHECKOUT',None)
    if a.exact_checkout:
        env['NX_EXACT_CHECKOUT']=str(a.exact_checkout.resolve())
        subprocess.run([sys.executable,str(delta/'test_observer_writer_wire.py'),'test_new_wire_node_actual_server'],env=env,check=True)
    else:subprocess.run([sys.executable,str(delta/'test_observer_deadline.py')],env=env,check=True)
