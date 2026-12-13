"""Validate sanitized Windows runner phase journal and bind exact run evidence."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

MIGRATIONS = (
    'core-broker-dispatch-authority', 'helper-selection-authority',
    'core-broker-dispatch-credentials', 'core-broker-dispatch-credential-fence',
    'large-transfer-authority', 'helper-selection-lifecycle-review',
    'agent-monotonic-witness', 'agent-witness-delegation', 'agent-witness-lifecycle',
    'agent-witness-scheduled-v6', 'agent-witness-terminal',
    'agent-witness-primary-settlement', 'agent-witness-primary-authorization-v10',
    'recovery-ack-issuance-lock-review', 'transfer-primary-settlement-v8',
    'transfer-primary-settlement-v9', 'transfer-primary-settlement-v10',
    'transfer-primary-settlement-v11',
)
COMMANDS = {'pg.version': ('initdb.exe', 8, {0})}
CHECKS = {('runner', 'BEGIN'): 'DISPOSABLE',
          ('runner.reliability', 'CHECK'): 'MIGRATIONS_COMPLETED_NATIVE_E2E_NOT_RUN',
          ('runner.cleanup', 'END'): 'ROOT_REMOVED'}
for c in ('primary', 'external'):
    COMMANDS.update({
        c+'.initdb': ('initdb.exe',45,{0}), c+'.start': ('pg_ctl.exe',30,{0}),
        c+'.identity': ('psql.exe',10,{0}), c+'.version': ('psql.exe',10,{0}),
        c+'.cleanup.before': ('pg_ctl.exe',8,{0,3}),
        c+'.cleanup.stop': ('pg_ctl.exe',15,{0}),
    })
    CHECKS[(c+'.version','CHECK')] = 'SERVER_VERSION_MATCH'
    CHECKS[(c+'.readiness','CHECK')] = 'READY_EXACT_DATA_DIR'
    CHECKS[(c+'.cleanup','CHECK')] = 'STOP_CONFIRMED'
    for i in range(1,6):
        COMMANDS[f'{c}.ready.{i}'] = ('pg_isready.exe',5,{0,1,2})
    for i in range(1,3):
        COMMANDS[f'{c}.cleanup.status.{i}'] = ('pg_ctl.exe',8,{3})
        COMMANDS[f'{c}.cleanup.port.{i}'] = ('pg_isready.exe',5,{2})
for i in range(1,6):
    COMMANDS[f'sql.role.{i}'] = ('psql.exe',30,{0})
for m in MIGRATIONS:
    COMMANDS['migration.'+m] = ('psql.exe',30,{0})


def validate(rows):
    seen, completed, checks = {}, {}, {}
    order, migrations = [], []
    version = None
    assert rows[0] == {'phase':'runner','event':'BEGIN','status':'DISPOSABLE'}, 'RUNNER_BEGIN'
    assert rows[-1] == {'phase':'runner.cleanup','event':'END','status':'ROOT_REMOVED'}, 'ROOT_REMOVED'
    for row in rows:
        assert isinstance(row, dict), 'ROW_TYPE'
        phase, event = row['phase'], row['event']
        key = (phase,event)
        assert key not in seen, 'DUPLICATE_PHASE'
        seen[key] = len(seen)
        if key == ('pg.version','CHECK'):
            assert set(row)=={'phase','event','status'}, 'VERSION_FIELDS'
            assert re.fullmatch(r'POSTGRESQL_[1-9][0-9]?\.[0-9]{1,3}',row['status']), 'VERSION_VALUE'
            assert int(row['status'].split('_')[1].split('.')[0])>=10, 'VERSION_MAJOR'
            version = row['status'].split('_')[1]
            assert version=='16.16', 'PG_VERSION_PIN_DRIFT'
            checks[key]=row['status']
        elif key in CHECKS:
            assert set(row)=={'phase','event','status'} and row['status']==CHECKS[key], 'CHECK_FAILED'
            checks[key]=row['status']
        else:
            assert phase in COMMANDS and event in ('BEGIN','END'), 'UNEXPECTED_PHASE'
            tool, timeout, exits = COMMANDS[phase]
            if event=='BEGIN':
                assert set(row)=={'phase','event','timeoutSec','tool'}, 'BEGIN_FIELDS'
                assert row['tool']==tool and type(row['timeoutSec']) is int and row['timeoutSec']==timeout, 'COMMAND_SCOPE'
                assert not order or order[-1] in completed, 'COMMAND_OVERLAP'
                order.append(phase)
            else:
                fields={'phase','event','status','exitCode','elapsedMs'}
                if phase.endswith('.start'):
                    fields.add('serverStartedMarker')
                    assert row.get('serverStartedMarker') is True, 'START_MARKER'
                assert set(row)==fields, 'END_FIELDS'
                assert order and order[-1]==phase and (phase,'BEGIN') in seen, 'COMMAND_ORDER'
                assert row['status']=='EXITED' and type(row['exitCode']) is int and row['exitCode'] in exits, 'COMMAND_EXIT'
                assert type(row['elapsedMs']) is int and 0<=row['elapsedMs']<=(timeout+15)*1000, 'COMMAND_TIME'
                completed[phase]=row
                if phase.startswith('migration.'):
                    migrations.append(phase.removeprefix('migration.'))
    assert set(order)==set(completed), 'UNPAIRED_COMMAND'
    assert set(CHECKS)<=set(checks) and version, 'MISSING_CHECK'
    assert tuple(migrations)==MIGRATIONS, 'MIGRATION_ORDER'
    assert [x for x in order if x.startswith('sql.role.')]==[f'sql.role.{i}' for i in range(1,6)], 'ROLE_ORDER'
    def before(a,b):
        assert seen[a]<seen[b], 'PHASE_ORDER'
    before(('pg.version','END'),('pg.version','CHECK'))
    previous=('pg.version','CHECK')
    for c in ('primary','external'):
        before(previous,(c+'.initdb','BEGIN'))
        before((c+'.initdb','END'),(c+'.start','BEGIN'))
        ready=[f'{c}.ready.{i}' for i in range(1,6) if f'{c}.ready.{i}' in completed]
        assert ready and ready==[f'{c}.ready.{i}' for i in range(1,len(ready)+1)], 'READY_SEQUENCE'
        assert all(completed[x]['exitCode'] in (1,2) for x in ready[:-1]) and completed[ready[-1]]['exitCode']==0, 'READY_EXIT'
        before((c+'.start','END'),(ready[0],'BEGIN'))
        before((ready[-1],'END'),(c+'.identity','BEGIN'))
        before((c+'.identity','END'),(c+'.version','BEGIN'))
        before((c+'.version','END'),(c+'.version','CHECK'))
        before((c+'.version','CHECK'),(c+'.readiness','CHECK'))
        previous=(c+'.readiness','CHECK')
        cleanup=c+'.cleanup.'
        b=cleanup+'before'
        assert b in completed, 'CLEANUP_BEFORE'
        before(('runner.reliability','CHECK'),(b,'BEGIN'))
        if completed[b]['exitCode']==0:
            assert cleanup+'stop' in completed, 'STOP_REQUIRED'
            before((b,'END'),(cleanup+'stop','BEGIN'))
            b=cleanup+'stop'
        else:
            assert cleanup+'stop' not in completed, 'UNEXPECTED_STOP'
        for i in (1,2):
            a=cleanup+f'status.{i}'
            p=cleanup+f'port.{i}'
            assert a in completed and p in completed, 'STOP_PROOF'
            before((b,'END'),(a,'BEGIN'))
            before((a,'END'),(p,'BEGIN'))
            b=p
        before((b,'END'),(c+'.cleanup','CHECK'))
        before((c+'.cleanup','CHECK'),('runner.cleanup','END'))
    before(previous,('migration.'+MIGRATIONS[0],'BEGIN'))
    before(('migration.'+MIGRATIONS[-1],'END'),('runner.reliability','CHECK'))
    return {'postgresqlVersion':version,'commands':len(completed),'phases':len(rows),
            'migrationCount':len(migrations),'readiness':'2/2','cleanup':'2/2',
            'boundedCommands':len(completed),'nativeE2E':'NOT_RUN','linuxHistoricalRecount':0}


def main():
    if not __debug__:
        raise SystemExit("ASSERTIONS_DISABLED")
    out=Path(sys.argv[1]).resolve(strict=True)
    sql_root=Path(sys.argv[2]).resolve(strict=True)
    runner_ok=sys.argv[3]=='success'
    def git(*args,cwd=None):
        return subprocess.check_output(['git',*args],cwd=cwd,text=True).strip()
    source=git('rev-parse','HEAD')
    tree=git('rev-parse','HEAD^{tree}')
    import os
    assert source==os.environ['GITHUB_SHA'], 'SOURCE_DRIFT'
    sql_source=git('rev-parse','HEAD',cwd=sql_root)
    sql_tree=git('rev-parse','HEAD^{tree}',cwd=sql_root)
    assert (sql_source,sql_tree)==('c9b8e06eb4413425719f7bd0ead140429a34aba9','25437da6d386c436a8e4f5ba8a90f617e02f88e5'), 'SQL_PIN_DRIFT'
    files=[]
    for name in ('portable-unit.json','runner-phases.jsonl','runner-phases.sha256','pg-distribution.json'):
        p=out/name
        if p.is_file():
            b=p.read_bytes()
            files.append({'name':name,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()})
    result={'source':source,'tree':tree,'sqlFixtureSource':sql_source,'sqlFixtureTree':sql_tree,
            'scope':'WINDOWS_RUNNER_RELIABILITY_ONLY_HISTORICAL_V11_SQL_FIXTURE',
            'workflowRunId':os.environ['GITHUB_RUN_ID'],'workflowRunAttempt':os.environ['GITHUB_RUN_ATTEMPT'],
            'runnerOs':os.environ['RUNNER_OS'],'runnerEnvironment':os.environ['RUNNER_ENVIRONMENT'],
            'files':files,'status':'UNCONFIRMED','productionAuthorized':False,'nativeE2E':'NOT_RUN',
            'linuxHistoricalRecount':0}
    try:
        # Failure receipts carry only an allowlisted phase and SQLSTATE.
        phase_file=out/'runner-phases.jsonl'
        if phase_file.is_file() and (out/'runner-phases.sha256').is_file():
            partial_bytes=phase_file.read_bytes()
            assert (out/'runner-phases.sha256').read_text().strip()==hashlib.sha256(partial_bytes).hexdigest()+'  runner-phases.jsonl', 'PHASE_HASH'
            partial=[json.loads(x) for x in partial_bytes.decode('utf-8').splitlines()]
            failures=[row for row in partial if row.get('event')=='END' and row.get('status')=='EXITED'
                      and row.get('phase') in COMMANDS and row.get('exitCode') not in COMMANDS[row['phase']][2]]
            result['failedCommands']=[{'phase':row['phase'],'exitCode':row['exitCode'],
                'sqlState':row.get('sqlState') if isinstance(row.get('sqlState'),str) and re.fullmatch(r'[0-9A-Z]{5}',row['sqlState']) else None}
                for row in failures]
        assert runner_ok, 'RUNNER_STEP_FAILED'
        dist=json.loads((out/'pg-distribution.json').read_text(encoding='utf-8-sig'))
        assert set(dist)=={'version','build','sha256','bytes','status'} and dist['version']=='16.16' and dist['build']=='16.16-4' and dist['sha256']=='0e826c1a89861d42ebd2cbbb39a98a6ee500e5a4777851b28649351813a9dd96' and dist['status']=='VERIFIED_ARCHIVE' and type(dist['bytes']) is int and dist['bytes']>0, 'PG_DISTRIBUTION_PIN'
        units=json.loads((out/'portable-unit.json').read_text(encoding='utf-8-sig'))
        assert units=={'status':'PASS','tests':5,'failures':0}, 'PORTABLE_UNIT'
        journal=(out/'runner-phases.jsonl').read_bytes()
        sidecar=(out/'runner-phases.sha256').read_text().strip()
        assert sidecar==hashlib.sha256(journal).hexdigest()+'  runner-phases.jsonl', 'PHASE_HASH'
        rows=[json.loads(x) for x in journal.decode('utf-8').splitlines()]
        result.update(validate(rows))
        result['status']='PASS'
    except (AssertionError,ValueError,KeyError,TypeError,OSError,IndexError) as e:
        # No raw exception text, arguments, paths or log text in the published result.
        result['reason']=str(e) if isinstance(e,AssertionError) and re.fullmatch(r'[A-Z0-9_]{1,60}',str(e)) else 'EVIDENCE_UNCONFIRMED'
    (out/'receipt.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('NX13_RUNNER_RECEIPT '+result['status'],flush=True)
    if result['status']!='PASS':
        raise SystemExit(1)

if __name__=='__main__':
    main()
