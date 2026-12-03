'use strict';
// Acceptance-only caller integration. No new transaction or lock owner.
const {createHash,X509Certificate}=require('node:crypto');
const {canonical,transitionDigest}=require('./transfer-pending-job-provider-review.cjs');
const sha=x=>createHash('sha256').update(x).digest('hex');
const domain='nexowire.provider.pending-job-live-observation.v1';
const fail=()=>{throw Error('PENDING_JOB_R6_CUSTODY_DENIED');};
const identitySQL="SELECT pg_backend_pid()::text AS pid,(pg_current_xact_id()::text::numeric % 4294967296)::text AS xid,(SELECT oid FROM pg_database WHERE datname=current_database())::text AS database,(extract(epoch FROM pg_postmaster_start_time())*1000000)::bigint::text AS \"serverStartedUs\",l.virtualtransaction AS vxid FROM pg_locks l WHERE l.locktype='transactionid' AND l.pid=pg_backend_pid() AND l.mode='ExclusiveLock' AND l.granted AND l.transactionid::text=(pg_current_xact_id()::text::numeric % 4294967296)::text";
async function identity(db){const r=await db.query(identitySQL);if(r.rows.length!==1)fail();return r.rows[0];}
async function attach(db,t,c,signal){
 const {bindPendingJobCustodyLocked,pendingJobCustodyMarkers}=await import('../../src/security/recovery-pending-job-custody.ts');
 if(typeof c.pendingJobLiveCustody?.tenantId!=='string'||!/^[0-9a-f-]{36}$/.test(c.pendingJobLiveCustody.tenantId))fail();
 await bindPendingJobCustodyLocked(db,t,signal);
 const tx=await identity(db),principal=sha(new X509Certificate(c.witness.clientCertificatePem).raw);
 const orig={head:{sequence:t.previousSequence,hash:t.previousHash},jobId:t.jobId,requestId:t.requestId,jobSha256:t.jobSha256,claimSha256:t.claimSha256};
 const binding=sha(canonical([domain,'transaction',c.pendingJobLiveCustody.tenantId,principal,transitionDigest(t),orig,tx]));
 const nxt={sequence:String(BigInt(t.previousSequence)+1n),hash:t.nextHash};
 const receipt=sha(canonical([domain,'stage-result',binding,nxt,t.planSha256]));
 const bytes=Buffer.from(sha('nexowire.ai07.pending-job-stage.v1|'+receipt),'hex');
 const m=[0,4,8,12].map(i=>bytes.readInt32BE(i)),p=pendingJobCustodyMarkers(t);
 const pairs=[[m[0],m[1]],[m[2],m[3]],[p[0],p[1]],[p[2],p[3]]];if(new Set(pairs.map(x=>x.join(','))).size!==4)fail();
 return {async staged(){signal?.throwIfAborted();if(canonical(await identity(db))!==canonical(tx))fail();
 for(const k of pairs.slice(0,2)){const r=await db.query('SELECT pg_try_advisory_xact_lock($1::integer,$2::integer) AS held',k);if(r.rows.length!==1||r.rows[0].held!==true)fail();}
 if(canonical(await identity(db))!==canonical(tx))fail();signal?.throwIfAborted();}};
}
module.exports={attach};
