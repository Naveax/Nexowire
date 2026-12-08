import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {reviewSystemAgentV6TaskDefinition} from '../../src/agent/windows-prelogin-lifecycle.js';
import {assertScheduledAgentJobMigrationAdmission} from '../../src/agent/windows-job-owner.js';

const enabled=process.platform==='win32'&&process.env.GITHUB_ACTIONS==='true'&&
  process.env.NX_AI05_DISPOSABLE_SCHEDULER_LAB==='1';
test('actual disposable disabled Task Scheduler COM definition binds reviewed digest without granting scheduled release',
  {skip:!enabled,timeout:100000},t=>{
    // Existing Windows PowerShell runner fixture owns registration/cleanup.
    // This process only runs the actual production-source read-only review.
    const marker=process.env.NX_AI05_LAB_STAGE_MARKER!;
    const receiptMarker=process.env.NX_AI05_LAB_RECEIPT_MARKER!;
    const expected=process.env.NX_AI05_LAB_DEFINITION_SHA256!;
    assert.match(expected,/^[a-f0-9]{64}$/);
    assert.match(marker,/^Nexowire controlled prelogin agent v1 [0-9a-f-]{36}$/);
    assert.ok(receiptMarker.startsWith(marker+' install-attempt:'));
    t.diagnostic('AI05_LAB_REVIEW_BEGIN');
    const result=reviewSystemAgentV6TaskDefinition(marker,expected);
    assert.equal(result.status,'PRELOGIN_AGENT_V6_TASK_DEFINITION_MATCHED_STATUS_ONLY');
    assert.equal(result.definitionSha256,expected);
    assert.equal(result.marker,receiptMarker);
    assert.equal(result.taskState,'Disabled');
    assert.equal(result.nativeCustodyVerified,false);
    assert.equal(result.activationAuthorized,false);
    assert.equal(result.releaseAuthorized,false);
    assert.equal(result.readbackDiagnostics.length,1);
    const trace=result.readbackDiagnostics[0]!;
    assert.equal(trace.spawn,'none');assert.equal(trace.exit,'0');assert.equal(trace.signal,'none');
    assert.equal(trace.stderrOther,'redacted');
    assert.ok(trace.elapsedMs>0&&trace.elapsedMs<=31000);
    const stages=trace.stages.map(v=>v.stage);
    for(const name of ['SHELL_ENTER','COM_CREATE_BEGIN','COM_PROGID_BEGIN','COM_PROGID_END','COM_ACTIVATOR_BEGIN','COM_ACTIVATOR_END','UTILITY_IMPORT_BEGIN','UTILITY_IMPORT_END','JSON_BEGIN','JSON_END','COM_CONNECT_END','COM_LOOKUP_END','COM_DEFINITION_END','COM_XML_END','COM_HISTORY_END','SHELL_DONE'])
      assert.ok(stages.includes(name),name);
    assert.ok(stages.every(v=>!v.startsWith('CIM_')));
    assert.equal(stages.filter(v=>v==='COM_LOOKUP_END').length,2);
    assert.equal(stages.filter(v=>v==='COM_DEFINITION_END').length,2);
    assert.equal(stages.filter(v=>v==='COM_XML_END').length,2);
    assert.equal(stages.filter(v=>v==='COM_HISTORY_END').length,2);
    for(let i=1;i<trace.stages.length;i++)assert.ok(trace.stages[i]!.elapsedMs>=trace.stages[i-1]!.elapsedMs);
    t.diagnostic('AI05_TASK_READBACK_TRACE '+JSON.stringify(trace));
    const wrong=(expected[0]==='a'?'b':'a')+expected.slice(1);
    assert.throws(()=>reviewSystemAgentV6TaskDefinition(marker,wrong),/TASK_DEFINITION_MISMATCH/);
    assert.throws(()=>reviewSystemAgentV6TaskDefinition('Nexowire controlled prelogin agent v1 '+randomUUID(),expected),/MARKER_MISMATCH/);
    assert.throws(()=>assertScheduledAgentJobMigrationAdmission(),/NATIVE_AGENT_TASK_JOB_PROTOCOL_MIGRATION_REQUIRED/);
    t.diagnostic('AI05_LAB_ACTUAL_COM_DEFINITION_READBACK_STATUS_ONLY');
});
