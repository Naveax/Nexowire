#!/usr/bin/env python3
"""Overlay on the exact previous two archives. Only new scoped tests.
No live machine, GitHub action, installation or old suite is executed.
"""
import argparse, hashlib, os, pathlib, shutil, subprocess, sys, tempfile, zipfile
BASE={'r9':'398a195ab7099c76056153e57b7993c5abf300432976d9ce29f048a26fc34383','observer':'ab8b1e73b4ab9f84c5a9be130c896f9a7ee8c29a6dba10b7f942b30abe9212db'}
def checked_extract(file,target,pin):
    assert hashlib.sha256(file.read_bytes()).hexdigest()==pin
    with zipfile.ZipFile(file) as z:
        assert z.testzip() is None
        names=z.namelist();assert len(names)==len(set(names))
        for n in names:
            p=pathlib.PurePosixPath(n);assert not p.is_absolute() and '..' not in p.parts and '\\' not in n
        z.extractall(target)
p=argparse.ArgumentParser();p.add_argument('r9',type=pathlib.Path);p.add_argument('observer',type=pathlib.Path);p.add_argument('--exact-checkout',type=pathlib.Path);args=p.parse_args();delta=pathlib.Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(prefix='nx-observer-wire-') as d:
    root=pathlib.Path(d);r9=root/'r9';prior=root/'prior';checked_extract(args.r9,r9,BASE['r9']);checked_extract(args.observer,prior,BASE['observer']);env={**os.environ,'PYTHONPATH':os.pathsep.join(map(str,[delta,prior,r9]))};env.pop('NX_EXACT_CHECKOUT',None)
    if args.exact_checkout:
        env['NX_EXACT_CHECKOUT']=str(args.exact_checkout.resolve());subprocess.run([sys.executable,str(delta/'test_observer_writer_wire.py'),'test_new_wire_node_actual_server'],env=env,check=True)
    else:
        subprocess.run([sys.executable,str(delta/'test_observer_writer_wire.py')],env=env,check=True);subprocess.run([sys.executable,str(delta/'test_observer_writer_multi.py')],env=env,check=True)
