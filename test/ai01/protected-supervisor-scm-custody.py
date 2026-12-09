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
def transfer_acl(root,phase):
    # Only the disposable hosted fixture tree. Record exact original ACE
    # provenance before legacy icacls, then conditionally repair mismatches.
    script=r'''
$ErrorActionPreference='Stop'
$root=$env:NX_LAB_ACL_ROOT
$trusted=@('S-1-5-18','S-1-5-32-544')
$runner=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function ReadRules($a){ @($a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) }
function LogAcl($p,$label){
  $a=Get-Acl -LiteralPath $p
  $owner=$a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  $rules=@(ReadRules $a)
  Write-Output ("NX_LAB_ACL "+$label+" owner="+$owner+" protected="+$a.AreAccessRulesProtected+" runner="+$runner)
  foreach($r in $rules){
    Write-Output ("NX_LAB_ACE "+$label+" sid="+$r.IdentityReference.Value+" inherited="+$r.IsInherited+" type="+$r.AccessControlType+" rights="+([int]$r.FileSystemRights).ToString("x8")+" inheritance="+$r.InheritanceFlags)
  }
}
function Exact($a,$directory){
  $rules=@(ReadRules $a)
  $owner=$a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if($owner -notin $trusted -or !$a.AreAccessRulesProtected -or $rules.Count -ne 2){return $false}
  foreach($sid in $trusted){
    $r=@($rules|Where-Object {$_.IdentityReference.Value -eq $sid})
    if($r.Count -ne 1 -or $r[0].IsInherited -or $r[0].AccessControlType -ne 'Allow' -or [int]$r[0].FileSystemRights -ne 2032127){return $false}
    if($directory){
      if([int]$r[0].InheritanceFlags -ne 3 -or [int]$r[0].PropagationFlags -ne 0){return $false}
    }elseif([int]$r[0].InheritanceFlags -ne 0){return $false}
  }
  return $true
}
if($env:NX_LAB_ACL_PHASE -eq 'before'){LogAcl $root 'before-legacy-root';exit 0}
LogAcl $root 'after-legacy-root'
$items=@(Get-Item -LiteralPath $root)+@(Get-ChildItem -LiteralPath $root -Recurse -Force)
$changed=0
foreach($item in $items){
  $a=Get-Acl -LiteralPath $item.FullName
  if(!(Exact $a $item.PSIsContainer)){
    # Preserve the already trusted owner; replace only the disposable DACL.
    if($a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'LAB_OWNER_NOT_TRUSTED'}
    $sddl=if($item.PSIsContainer){'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'}else{'D:P(A;;FA;;;SY)(A;;FA;;;BA)'}
    $a.SetSecurityDescriptorSddlForm($sddl,[System.Security.AccessControl.AccessControlSections]::Access)
    Set-Acl -LiteralPath $item.FullName -AclObject $a
    $changed++
  }
  if(!(Exact (Get-Acl -LiteralPath $item.FullName) $item.PSIsContainer)){throw 'LAB_DACL_READBACK_MISMATCH'}
}
LogAcl $root 'deterministic-root'
Write-Output ("NX_LAB_DACL_EXACT PASS objects="+$items.Count+" repaired="+$changed)
$bad=Join-Path $root 'negative-parent'
$a=Get-Acl -LiteralPath $bad
$a.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FW;;;BU)',[System.Security.AccessControl.AccessControlSections]::Access)
Set-Acl -LiteralPath $bad -AclObject $a
LogAcl $bad 'negative-parent'
'''
    env={**os.environ,'NX_LAB_ACL_ROOT':str(root),'NX_LAB_ACL_PHASE':phase}
    p=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',script],env=env,capture_output=True,text=True,timeout=90)
    print(p.stdout,flush=True)
    if p.returncode:raise RuntimeError(('fixture ACL readback',p.returncode,p.stderr))
def main():
    assert run(SC,'query',SERVICE,check=False).returncode==1060,'LAB service name must be absent'
    with tempfile.TemporaryDirectory(prefix='nx-scm-custody-',dir=os.environ['RUNNER_TEMP']) as tmp:
        root=Path(tmp);exe=root/'nx-scm-lab.exe';shutil.copyfile(sys.argv[1],exe)
        payload=root/'payload';payload.mkdir();sub=payload/'sub';sub.mkdir()
        (payload/'alpha.bin').write_bytes(b'alpha');(sub/'beta.bin').write_bytes(b'beta')
        observer=len(sys.argv)==3 and sys.argv[2] in ('observer-only','ledger-view-only','process-view-only','transfer-process-only','observer-lifetime-only')
        ledger_view=observer and sys.argv[2]=='ledger-view-only'
        process_view=observer and sys.argv[2]=='process-view-only'
        transfer_view=observer and sys.argv[2]=='transfer-process-only'
        lifetime_view=observer and sys.argv[2]=='observer-lifetime-only'
        node_view=len(sys.argv)==3 and sys.argv[2]=='receiver-node-only'
        receipt_view=len(sys.argv)==3 and sys.argv[2]=='original-receipt-handoff-only'
        worker_view=len(sys.argv)==3 and sys.argv[2]=='worker-retirement-only'
        if worker_view:
            (root/'worker-retirement-only').touch();acl(root/'worker-retirement-only')
        if receipt_view:
            for name in ('new-stage','new-receipts'):
                d=root/name;d.mkdir(mode=0o777);acl(d,True)
            stage=root/'new-stage'/'stage.part';stage.touch();acl(stage)
            (root/'original-receipt-handoff-only').touch();acl(root/'original-receipt-handoff-only')
        if node_view:
            assets=Path(os.environ['NX_LAB_NODE_ASSETS'])
            shutil.copyfile(shutil.which('node'),root/'node.exe')
            for name in ('receiver.mjs','native-transfer-io.mts','receiver.node'):
                shutil.copyfile(assets/name,root/name)
            data=root/'receiver-data';data.mkdir(mode=0o777)
            (data/'source.bin').write_bytes(b'abcdef');(data/'stage.part').touch()
            (root/'receiver-node-only').touch()
            acl(data,True)
            for f in [*data.iterdir(),root/'node.exe',root/'receiver.mjs',root/'native-transfer-io.mts',root/'receiver.node',root/'receiver-node-only']:acl(f)
        if observer:
            (root/(sys.argv[2])).write_bytes(b'local fixture only')
            for n in range(16):(root/f'obs{n:02}.bin').write_bytes(f'observer-fixture-{n}'.encode('ascii'))
        if transfer_view:
            source=root/'source.bin';source.touch()
            run(str(Path(os.environ['SystemRoot'])/'System32/fsutil.exe'),'sparse','setflag',str(source))
            with source.open('r+b') as f:f.truncate(4*1024**3)
            (root/'stage.part').touch()
            (root/'negative-parent').mkdir();(root/'negative-parent'/'stage.part').touch()
            (root/'mode700').mkdir(mode=0o700)
            (root/'mode777').mkdir(mode=0o777)
            transfer_acl(root,'before')
            # Same native probe on fresh directories, before any legacy ACL changes.
            print('NX_LAB_NATIVE_BEFORE_LEGACY\n'+run(str(exe),'--lab-parent-readback').stdout,flush=True)
        for d in (root,payload,sub):acl(d,True)
        if transfer_view:
            acl(root/'negative-parent',True)
            acl(root/'mode700',True);acl(root/'mode777',True)
            for f in (root/'source.bin',root/'stage.part',root/'negative-parent'/'stage.part'):acl(f)
        if observer:
            for f in [root/(sys.argv[2]),*(root.glob('obs*.bin'))]:acl(f)
        for f in (exe,payload/'alpha.bin',sub/'beta.bin'):acl(f)
        if transfer_view:
            transfer_acl(root,'after')
            print('NX_LAB_NATIVE_AFTER_LEGACY\n'+run(str(exe),'--lab-parent-readback').stdout,flush=True)
            p=run(str(exe),'--lab-parent-provision',check=False)
            print('NX_LAB_NATIVE_EXACT_FIXTURE_PROVISION\n'+p.stdout,flush=True)
            if p.returncode:raise RuntimeError(('raw fixture DACL',p.returncode,p.stderr))
        # No transfer or sparse file prerequisite for observer lifetime.
        # Read actual path DACL and file ID immediately before SCM start and
        # after its native result for correlation; no additional mutation.
        def parent_snapshot(label):
            env={**os.environ,'NX_LAB_ACL_ROOT':str(root)}
            p=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',
                '$ErrorActionPreference="Stop"; foreach($p in @($env:NX_LAB_ACL_ROOT,(Join-Path $env:NX_LAB_ACL_ROOT "negative-parent"))){$a=Get-Acl -LiteralPath $p; Write-Output ($p+" "+$a.Sddl); & fsutil.exe file queryfileid $p; if($LASTEXITCODE -ne 0){throw "FILE_ID_FAILED"}}'],
                env=env,capture_output=True,text=True,timeout=15)
            print('NX_LAB_PATH_SNAPSHOT '+label+'\n'+p.stdout,flush=True)
            if p.returncode:raise RuntimeError(('path snapshot',p.stderr))
        created=False
        try:
            run(SC,'create',SERVICE,'binPath=','"'+str(exe)+'"','start=','demand','type=','own','obj=','LocalSystem')
            created=True
            run(SC,'sidtype',SERVICE,'unrestricted')
            run(SC,'sdset',SERVICE,'D:(A;;GA;;;SY)(A;;GA;;;BA)')
            if transfer_view:
                parent_snapshot('before-service-start')
                print('NX_LAB_RUNNER_NATIVE before-service-start\n'+run(str(exe),'--lab-parent-readback').stdout,flush=True)
            start=run(SC,'start',SERVICE,check=False)
            result=root/'result.txt';end=time.monotonic()+15
            # Existence is NOT publication: native lab_write opens exclusively.
            # Require actual STOPPED before reading result/trace; no timeout
            # treated as success and no ACL workaround for evidence reads.
            while time.monotonic()<end:
                q=run(SC,'queryex',SERVICE,check=False)
                if q.returncode==0 and 'STOPPED' in q.stdout:break
                time.sleep(.05)
            else:raise RuntimeError(('LAB STOPPED barrier',start.stdout,start.stderr,q.stdout))
            if not result.exists():raise RuntimeError(('LAB result absent after STOPPED',start.stdout,start.stderr,q.stdout))
            try:out=result.read_text(encoding='ascii')
            except PermissionError as e:
                print('NX_LAB_RESULT_READ_DENIED_AFTER_STOPPED',e.winerror,run(ICACLS,str(result),check=False).stdout,flush=True)
                raise
            print(out,flush=True)
            if node_view:
                trace=root/'node-receiver-trace.txt'
                if not trace.exists():raise RuntimeError('missing Node receiver trace')
                print(trace.read_text(encoding='ascii'),flush=True)
            if transfer_view:
                trace=root/'native-parent-trace.txt'
                if trace.exists():print(trace.read_text(encoding='ascii'),flush=True)
                parent_snapshot('after-native-result')
                print('NX_LAB_RUNNER_NATIVE after-native-result\n'+run(str(exe),'--lab-parent-readback').stdout,flush=True)
            expected=('NX_SCM_CUSTODY observer_five_stage_local_hold_distinct_raw_codec_and_early_exit_denial PASS' if observer else 'NX_SCM_CUSTODY measurement_late_file_late_subdirectory_sticky_and_unprovisioned_observer_denial PASS')
            if ledger_view:expected='NX_SCM_CUSTODY ledger_crt_duplicate_raw_identity_substitution_and_owner_lifetime PASS'
            if process_view:expected='NX_SCM_CUSTODY remote_process_object_ledger_and_exit_denial PASS'
            if transfer_view:expected='NX_SCM_CUSTODY transfer_4gib_source_empty_stage_remote_identity_original_owner_denial PASS'
            if lifetime_view:expected='NX_SCM_CUSTODY observer_wrong_slot_early_close_explicit_finish_premature_finish_exit_5of5 PASS'
            if node_view:expected='NX_SCM_CUSTODY actual_node_receiver_borrowed_source_and_target_readback PASS'
            if receipt_view:expected='NX_SCM_CUSTODY original_receipt_kernel_handoff_combined_retirement_quarantine PASS'
            if worker_view:expected='NX_SCM_CUSTODY worker_wrong_job_quarantine_explicit_retire_and_final_close PASS'
            assert out==expected
        finally:
            if created:
                run(SC,'stop',SERVICE,check=False)
                end=time.monotonic()+8
                while time.monotonic()<end:
                    q=run(SC,'query',SERVICE,check=False)
                    if q.returncode==1060 or 'STOPPED' in q.stdout:break
                    time.sleep(.1)
                else:raise RuntimeError('LAB STOPPED cleanup barrier incomplete')
                run(SC,'delete',SERVICE)
                end=time.monotonic()+8
                while time.monotonic()<end:
                    if run(SC,'query',SERVICE,check=False).returncode==1060:break
                    time.sleep(.1)
                else:raise RuntimeError('LAB service cleanup incomplete')
    print('NX_SCM_CUSTODY disposable_scm_cleanup PASS',flush=True)
if __name__=='__main__':main()
