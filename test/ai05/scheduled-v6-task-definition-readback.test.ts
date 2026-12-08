import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {reviewSystemAgentV6TaskDefinition} from '../../src/agent/windows-prelogin-lifecycle.js';
import {assertScheduledAgentJobMigrationAdmission} from '../../src/agent/windows-job-owner.js';

const enabled=process.platform==='win32'&&process.env.GITHUB_ACTIONS==='true'&&
  process.env.NX_AI05_DISPOSABLE_SCHEDULER_LAB==='1';
const powershell='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
const marker='Nexowire controlled prelogin agent v1 '+randomUUID();
const receiptMarker=marker+' install-attempt:'+randomUUID();
const taskName='Nexowire Prelogin Agent';
const commandArgs='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\\ProgramData\\Nexowire\\system-agent\\launch.ps1"';
function ps(v:string){return "'"+v.replaceAll("'","''")+"'";}
function run(script:string):unknown{
  const raw=execFileSync(powershell,['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',
    Buffer.from("$ErrorActionPreference='Stop'\n"+script,'utf16le').toString('base64')],{
    encoding:'utf8',windowsHide:true,timeout:30000,maxBuffer:256*1024,
    env:{SystemRoot:'C:\\Windows',windir:'C:\\Windows',
      PATH:'C:\\Windows\\System32;C:\\Windows',
      PSModulePath:'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules'}
  });
  return JSON.parse(raw.trim());
}
const setup=[
  '$name='+ps(taskName), '$marker='+ps(receiptMarker),
  "$s=New-Object -ComObject 'Schedule.Service';$s.Connect();$f=$s.GetFolder('\\')",
];
test('actual disposable disabled Task Scheduler COM definition binds reviewed digest without granting scheduled release',
  {skip:!enabled,timeout:100000},()=>{
    // Hosted disposable runner only. Never overwrite, start, enable or use an
    // existing task. Register no runnable instance or product launcher.
    assert.equal(run([...setup,
      '$absent=$false',
      'try{$null=$f.GetTask($name)}catch{$e=$_.Exception;while($null -ne $e.InnerException){$e=$e.InnerException};if([int]$e.HResult -ne -2147024894){throw};$absent=$true}',
      'if(-not $absent){throw "AI05_LAB_TASK_ALREADY_EXISTS"}',
      'ConvertTo-Json -InputObject $absent -Compress'
    ].join('\n')),true);
    try{
      const initial=run([...setup,
        '$a=New-ScheduledTaskAction -Execute '+ps(powershell)+' -Argument '+ps(commandArgs),
        '$t=New-ScheduledTaskTrigger -AtStartup',
        "$p=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest",
        '$settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew',
        '$settings.Enabled=$false',
        'Register-ScheduledTask -TaskPath \'\\\' -TaskName $name -Action $a -Trigger $t -Principal $p -Settings $settings -Description $marker | Out-Null',
        '$r=$f.GetTask($name)',
        'if($r.Enabled -ne $false -or [int]$r.GetInstances(0).Count -ne 0 -or $r.Definition.RegistrationInfo.Description -cne $marker){throw "AI05_LAB_NOT_INERT"}',
        '$sha=[Security.Cryptography.SHA256]::Create()',
        'try{$digest=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$r.Xml)))).Replace("-","").ToLowerInvariant()}finally{$sha.Dispose()}',
        '[pscustomobject]@{definitionSha256=$digest;marker=$marker}|ConvertTo-Json -Compress',
      ].join('\n')) as {definitionSha256:string;marker:string};
      assert.match(initial.definitionSha256,/^[a-f0-9]{64}$/);
      const result=reviewSystemAgentV6TaskDefinition(marker,initial.definitionSha256);
      assert.equal(result.status,'PRELOGIN_AGENT_V6_TASK_DEFINITION_MATCHED_STATUS_ONLY');
      assert.equal(result.definitionSha256,initial.definitionSha256);
      assert.equal(result.marker,receiptMarker);
      assert.equal(result.taskState,'Disabled');
      assert.equal(result.nativeCustodyVerified,false);
      assert.equal(result.activationAuthorized,false);
      assert.equal(result.releaseAuthorized,false);
      const wrong=(initial.definitionSha256[0]==='a'?'b':'a')+initial.definitionSha256.slice(1);
      assert.throws(()=>reviewSystemAgentV6TaskDefinition(marker,wrong),/TASK_DEFINITION_MISMATCH/);
      assert.throws(()=>reviewSystemAgentV6TaskDefinition('Nexowire controlled prelogin agent v1 '+randomUUID(),initial.definitionSha256),/MARKER_MISMATCH/);
      assert.throws(()=>assertScheduledAgentJobMigrationAdmission(),/NATIVE_AGENT_TASK_JOB_PROTOCOL_MIGRATION_REQUIRED/);
    }finally{
      const cleaned=run([...setup,
        '$r=$null',
        'try{$r=$f.GetTask($name)}catch{$e=$_.Exception;while($null -ne $e.InnerException){$e=$e.InnerException};if([int]$e.HResult -ne -2147024894){throw}}',
        'if($null -ne $r){if($r.Definition.RegistrationInfo.Description -cne $marker -or $r.Enabled -ne $false -or [int]$r.GetInstances(0).Count -ne 0){throw "AI05_LAB_CLEANUP_UNKNOWN"};$f.DeleteTask($name,0)}',
        'ConvertTo-Json -InputObject $true -Compress',
      ].join('\n'));
      assert.equal(cleaned,true);
    }
});
