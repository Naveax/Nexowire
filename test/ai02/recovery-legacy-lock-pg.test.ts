import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {Pool} from 'pg';
import type {DispatchStorePool} from '../../src/agent/postgres-broker-dispatch-authority.js';
import {withLegacyAdmissionLocked,assertOutsideLegacyObserver} from '../../src/security/recovery-legacy-admission.js';
import {createHelperSelectionTlsFixture,createHelperLegacyWitnessFixture} from '../ai05/helper-selection-tls-fixture.js';

// Explicit isolated LOCK fixture, not a migration/role/physical acceptance.
// No ambient DSN or shared cluster. Reuses the accepted signed mTLS fixture.
const requested=process.env.NX02_LEGACY_LOCK_REAL_PG_FIXTURE==='1';
test('actual PostgreSQL common lock: blocked competitor, reentry, timeout and late observer denial',{
  skip:!requested,timeout:60000,
},async t=>{
  assert.notEqual(process.getuid?.(),0,'disposable initdb must not run as root');
  const dir=mkdtempSync(path.join(tmpdir(),'nx02-legacy-lock-'));
  const socket=path.join(dir,'socket'),data=path.join(dir,'data'),port=55491;
  mkdirSync(socket,{mode:0o700});
  // Socket path is the newly created private directory, never a caller input.
  const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PG')));
  env.LC_ALL='C';
  const exec=(p:string,args:string[])=>execFileSync(p,args,{env,timeout:30000,encoding:'utf8',stdio:['ignore','pipe','pipe']});
  let started=false,first:Pool|undefined,second:Pool|undefined;
  try{
    exec('initdb',['-D',data,'-U','nx_fixture_admin','--auth=trust','--no-locale']);
    exec('pg_ctl',['-D',data,'-l',path.join(dir,'postgres.log'),'-o',`-c listen_addresses='' -c unix_socket_directories='${socket}' -p ${port}`,'-w','start']);started=true;
    // Test-only cluster/table: test exact common row lock behavior, not schema
    // migration or authority. Existing accepted V3 role fixture is unchanged.
    const mk=()=>new Pool({host:socket,port,user:'nx_fixture_admin',database:'postgres',ssl:false,max:2,connectionTimeoutMillis:3000,statement_timeout:5000});
    first=mk();second=mk();
    const authorityId=randomUUID(),ownerId=randomUUID();
    await first.query('CREATE SCHEMA core_dispatch; CREATE TABLE core_dispatch.authorities(authority_id uuid PRIMARY KEY,lifecycle_store_id uuid,lifecycle_sequence bigint,lifecycle_head text)');
    await first.query('INSERT INTO core_dispatch.authorities(authority_id) VALUES($1)',[authorityId]);
    const tls=createHelperSelectionTlsFixture();t.after(()=>tls.close());
    const {witnessFor}=await createHelperLegacyWitnessFixture(t,tls),witness=witnessFor({authorityId,ownerId});
    let connects=0;
    const wrap=(pool:Pool):DispatchStorePool=>({async connect(){connects++;const c=await pool.connect();return {query:async(sql,values=[])=>({rows:(await c.query(sql,values)).rows as Record<string,unknown>[]}),release:(destroy=false)=>c.release(destroy)};}});
    const a=wrap(first),b=wrap(second);
    const competitor=async(short=false)=>{const c=await second!.connect();let destroy=false;try{await c.query('BEGIN');await c.query(short?"SET LOCAL lock_timeout='150ms'":"SET LOCAL lock_timeout='2000ms'");await c.query('SELECT authority_id FROM core_dispatch.authorities WHERE authority_id=$1 FOR UPDATE',[authorityId]);}finally{try{await c.query('ROLLBACK');}catch{destroy=true;}c.release(destroy);}};
    let enter!:()=>void,finish!:()=>void;
    const entered=new Promise<void>(resolve=>{enter=resolve;});const held=new Promise<void>(resolve=>{finish=resolve;});
    const running=withLegacyAdmissionLocked(a,witness,async()=>{enter();await held;return 'status';});
    await Promise.race([entered,running.then(()=>{throw Error('observer did not enter');})]);
    try{await assert.rejects(competitor(true),(e:unknown)=>typeof e==='object'&&e!==null&&'code' in e&&e.code==='55P03');}
    finally{finish();}
    assert.equal(await running,'status');await competitor();t.diagnostic('PASS independent connection blocked until common-lock release');
    const before=connects;
    await assert.rejects(withLegacyAdmissionLocked(a,witness,()=>withLegacyAdmissionLocked(b,witness,async()=>true)),/OBSERVER_LOCK_REENTRY_DENIED/);
    assert.equal(connects,before+1);await competitor();t.diagnostic('PASS same-chain cross-pool reentry denied before second connection');
    let late!:()=>void,observed!:()=>void;
    const pending=new Promise<void>(resolve=>{late=resolve;});const startedObserver=new Promise<void>(resolve=>{observed=resolve;});
    let lateDenied=false;
    const timed=withLegacyAdmissionLocked(a,witness,async signal=>{observed();await pending;assert.equal(signal.aborted,true);assert.throws(assertOutsideLegacyObserver,/REENTRY_DENIED/);lateDenied=true;return true;},50);
    await Promise.race([startedObserver,timed.then(()=>{throw Error('observer did not enter');})]);
    try{await assert.rejects(timed,/OBSERVER_TIMEOUT/);await competitor();}
    finally{late();}
    // The observer must never become a successful result after lock release.
    await new Promise<void>(resolve=>setImmediate(resolve));assert.equal(lateDenied,true);
    t.diagnostic('PASS timeout destroys connection; second session acquires lock; late result denied');
    t.diagnostic('REAL_PG_LEGACY_LOCK 3 PASS; migration/physical acceptance NOT_RUN');
  }finally{
    if(first)await first.end();if(second)await second.end();
    if(started)exec('pg_ctl',['-D',data,'-m','immediate','-w','stop']);
    rmSync(dir,{recursive:true,force:true});
  }
});
