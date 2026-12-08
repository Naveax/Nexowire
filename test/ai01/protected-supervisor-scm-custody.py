"""New isolated Windows SCM/inventory acceptance only, not the product host.
No product runtime signing, effect authorization, or installation on user devices.
"""
import os,subprocess,tempfile,time,shutil,sys
from pathlib import Path
SERVICE='NexowireProtectedSupervisorLab'
SC=str(Path(os.environ['SystemRoot'])/'System32/sc.exe')
ICACLS=str(Path(os.environ['SystemRoot'])/'System32/icacls.exe')
def run(*args,check=True):
    p=subprocess.run(args,capture_output=True,text=True,timeout=15)
    if check and p.returncode:raise RuntimeError((args,p.returncode,p.stdout,p.stderr))
    return p
def acl(path,directory=False):
    perms='(OI)(CI)F' if directory else 'F'
    run(ICACLS,str(path),'/inheritance:r','/grant:r','*S-1-5-18:'+perms,'*S-1-5-32-544:'+perms)
    run(ICACLS,str(path),'/setowner','*S-1-5-32-544')
def main():
    assert run(SC,'query',SERVICE,check=False).returncode==1060,'LAB service name must be absent'
    with tempfile.TemporaryDirectory(prefix='nx-scm-custody-',dir=os.environ['RUNNER_TEMP']) as tmp:
        root=Path(tmp);exe=root/'nx-scm-lab.exe';shutil.copyfile(sys.argv[1],exe)
        payload=root/'payload';payload.mkdir();sub=payload/'sub';sub.mkdir()
        (payload/'alpha.bin').write_bytes(b'alpha');(sub/'beta.bin').write_bytes(b'beta')
        observer=len(sys.argv)==3 and sys.argv[2] in ('observer-only','ledger-view-only','process-view-only','transfer-process-only')
        ledger_view=observer and sys.argv[2]=='ledger-view-only'
        process_view=observer and sys.argv[2]=='process-view-only'
        transfer_view=observer and sys.argv[2]=='transfer-process-only'
        if observer:
            (root/(sys.argv[2])).write_bytes(b'local fixture only')
            for n in range(16):(root/f'obs{n:02}.bin').write_bytes(f'observer-fixture-{n}'.encode('ascii'))
        if transfer_view:
            source=root/'source.bin';source.touch()
            run(str(Path(os.environ['SystemRoot'])/'System32/fsutil.exe'),'sparse','setflag',str(source))
            with source.open('r+b') as f:f.truncate(4*1024**3)
            (root/'stage.part').touch()
        for d in (root,payload,sub):acl(d,True)
        if transfer_view:
            for f in (root/'source.bin',root/'stage.part'):acl(f)
        if observer:
            for f in [root/(sys.argv[2]),*(root.glob('obs*.bin'))]:acl(f)
        for f in (exe,payload/'alpha.bin',sub/'beta.bin'):acl(f)
        created=False
        try:
            run(SC,'create',SERVICE,'binPath=','"'+str(exe)+'"','start=','demand','type=','own','obj=','LocalSystem')
            created=True
            run(SC,'sidtype',SERVICE,'unrestricted')
            run(SC,'sdset',SERVICE,'D:(A;;GA;;;SY)(A;;GA;;;BA)')
            start=run(SC,'start',SERVICE,check=False)
            result=root/'result.txt';end=time.monotonic()+15
            while not result.exists() and time.monotonic()<end:time.sleep(.05)
            if not result.exists():raise RuntimeError((start.stdout,start.stderr,run(SC,'queryex',SERVICE,check=False).stdout))
            out=result.read_text(encoding='ascii');print(out,flush=True)
            expected=('NX_SCM_CUSTODY observer_five_stage_local_hold_distinct_raw_codec_and_early_exit_denial PASS' if observer else 'NX_SCM_CUSTODY measurement_late_file_late_subdirectory_sticky_and_unprovisioned_observer_denial PASS')
            if ledger_view:expected='NX_SCM_CUSTODY ledger_crt_duplicate_raw_identity_substitution_and_owner_lifetime PASS'
            if process_view:expected='NX_SCM_CUSTODY remote_process_object_ledger_and_exit_denial PASS'
            if transfer_view:expected='NX_SCM_CUSTODY transfer_4gib_source_empty_stage_remote_identity_original_owner_denial PASS'
            assert out==expected
        finally:
            if created:
                run(SC,'stop',SERVICE,check=False)
                end=time.monotonic()+8
                while time.monotonic()<end:
                    q=run(SC,'query',SERVICE,check=False)
                    if q.returncode==1060 or 'STOPPED' in q.stdout:break
                    time.sleep(.1)
                run(SC,'delete',SERVICE)
                end=time.monotonic()+8
                while time.monotonic()<end:
                    if run(SC,'query',SERVICE,check=False).returncode==1060:break
                    time.sleep(.1)
                else:raise RuntimeError('LAB service cleanup incomplete')
    print('NX_SCM_CUSTODY disposable_scm_cleanup PASS',flush=True)
if __name__=='__main__':main()
