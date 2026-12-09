import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID as uid} from 'node:crypto';
import {readFileSync} from 'node:fs';
import pg from 'pg';
import {assertHelperSelectionStartup} from '../../src/security/protected-helper-services-startup.js';

const enabled=process.env.NX_AI05_HELPER_STARTUP_UNION_LAB==='1'&&process.env.GITHUB_ACTIONS==='true'&&process.env.RUNNER_ENVIRONMENT==='github-hosted';
const {Pool}=pg;
test('owner Helper startup union completes restricted PG cleanup before admission',{skip:!enabled,timeout:30000},async t=>{
 const config={host:'127.0.0.1',port:Number(process.env.NEXOWIRE_HELPER_SELECTION_PG_PORT),database:'nexowire_helper_ci',password:'fixture-only-not-production',connectionTimeoutMillis:3000,max:4};
 const admin=new Pool({...config,user:'nexowire_helper_ci'});
 const reader=new Pool({...config,user:'nx_ai05_startup_reader'});
 t.after(async()=>{await reader.end();await admin.end();});
 for(const name of ['core-broker-dispatch-authority.sql','helper-selection-authority.sql'])await admin.query(readFileSync(new URL('../../sql/'+name,import.meta.url),'utf8'));
 await admin.query("CREATE ROLE nx_ai05_startup_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'fixture-only-not-production'; GRANT USAGE ON SCHEMA core_dispatch,helper_selection TO nx_ai05_startup_reader; GRANT SELECT ON core_dispatch.grants,helper_selection.selections TO nx_ai05_startup_reader");
 const scope={authorityId:uid(),deviceId:uid(),ownerId:uid(),deviceEpoch:uid(),sessionEpoch:uid(),ownerEpoch:1,generation:7,brokerId:uid()};
 const args=[scope.authorityId,scope.deviceId,scope.ownerId,scope.deviceEpoch,scope.sessionEpoch,scope.ownerEpoch,scope.generation,scope.brokerId];
 const revision=uid();
 await admin.query('INSERT INTO core_dispatch.authorities(authority_id,max_seen_ms) VALUES($1,$2)',[scope.authorityId,Date.now()]);
 await admin.query("INSERT INTO core_dispatch.grants(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,state,core_enabled) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'ACTIVE',false)",args);
 await admin.query('INSERT INTO helper_selection.selections(authority_id,device_id,owner_id,device_epoch,session_epoch,owner_epoch,generation,broker_id,revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',[...args,revision]);
 for(const mode of ['none','rollback-failure','rollback-abort','release-failure','release-abort','acquire-abort','wrong-scope']){
  const ctrl=new AbortController(),events=[];
  const pool={async connect(){
   const db=await reader.connect();events.push('acquire');
   if(mode==='acquire-abort')ctrl.abort();
   return {async query(sql,values){
    if(sql==='ROLLBACK'){
     events.push('rollback');
     if(mode==='rollback-failure')throw Error('LAB_ROLLBACK_FAILURE');
     const result=await db.query(sql,values);
     if(mode==='rollback-abort')ctrl.abort();
     return result;
    }
    if(sql.startsWith('SELECT '))events.push('read');
    return db.query(sql,values);
   },release(destroy){
    events.push(destroy?'destroy':'release');db.release(destroy);
    if(mode==='release-failure')throw Error('LAB_RELEASE_FAILURE');
    if(mode==='release-abort')ctrl.abort();
   }};
  }};
  const work=assertHelperSelectionStartup(pool,mode==='wrong-scope'?{...scope,brokerId:uid()}:scope,ctrl.signal);
  if(mode==='none')await work;
  else await assert.rejects(work,mode==='rollback-failure'?/HELPER_STARTUP_CONNECTION_UNVERIFIED/:mode==='wrong-scope'?/HELPER_STARTUP_SCOPE_UNVERIFIED/:mode==='release-failure'?/LAB_RELEASE_FAILURE/:undefined);
  assert.deepEqual(events,mode==='acquire-abort'?['acquire','destroy']:mode==='wrong-scope'?['acquire','read','read','destroy']:['acquire','read','read','rollback',mode==='rollback-failure'?'destroy':'release'],mode);
 }
 const grant=(await admin.query('SELECT state,core_enabled,generation FROM core_dispatch.grants WHERE authority_id=$1 AND device_id=$2',[scope.authorityId,scope.deviceId])).rows[0];
 assert.equal(grant.state,'ACTIVE');assert.equal(grant.core_enabled,false);assert.equal(Number(grant.generation),scope.generation);
 assert.equal((await admin.query('SELECT revision FROM helper_selection.selections WHERE authority_id=$1 AND device_id=$2',[scope.authorityId,scope.deviceId])).rows[0].revision,revision);
 t.diagnostic('NX_AI05_HELPER_STARTUP_CLEANUP_UNION PASS: restricted PG, late cancellation, acquisition cancellation, scope denial, unchanged rows');
});
