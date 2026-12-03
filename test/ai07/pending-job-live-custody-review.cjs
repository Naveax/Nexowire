'use strict';
// ACCEPTANCE ONLY. Wrap the existing client's pool, never take a competing
// authority lock. An observation is not permission to sign/append: the
// provider must independently reobserve and bind the SAME live identity.
const assert=require('node:assert/strict'),{createHash}=require('node:crypto');
const sha=x=>createHash('sha256').update(x).digest('hex');
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(x);
const hash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const seq=x=>typeof x==='string'&&/^(0|[1-9][0-9]{0,18})$/.test(x)&&BigInt(x)<=9223372036854775807n;
const deny=()=>{throw Error('PENDING_LIVE_CUSTODY_DENIED');};
function committed(r,scope){
 if(!r||r.authorityId!==scope.authorityId||r.storeId!==scope.storeId||!seq(r.head?.sequence)||!hash(r.head?.hash)||typeof r.job!=='string'||typeof r.claim!=='string'||!Array.isArray(r.devices)||r.devices.length!==2||!r.devices.every(uuid)||r.devices[0]===r.devices[1])deny();
 const j=JSON.parse(r.job),c=JSON.parse(r.claim);
 if(j.id!==scope.jobId||j.authority_id!==scope.authorityId||c.job_id!==scope.jobId||c.request_id!==scope.requestId||j.source_device_id!==r.devices[0]||j.target_device_id!==r.devices[1])deny();
 return Object.freeze({...scope,head:Object.freeze({...r.head}),jobSha256:sha(r.job),claimSha256:sha(r.claim),devices:Object.freeze([...r.devices])});
}
function markerPairs(f){
 const b=createHash('sha256').update(['nexowire.ai07.pending-job-live-review.v1',f.authorityId,f.storeId,f.jobId,f.requestId,f.head.sequence,f.head.hash,f.jobSha256,f.claimSha256].join('|')).digest();
 const m=[0,4,8,12].map(i=>b.readInt32BE(i));if(m[0]===m[2]&&m[1]===m[3])deny();return [m.slice(0,2),m.slice(2,4)];
}
const observeSQL='SELECT helper_selection.observe_pending_transfer_lock_review($1,$2,$3,$4,$5,$6,$7,$8) AS observation';
async function observe(reader,f){
 const {rows}=await reader.query(observeSQL,[f.authorityId,f.storeId,f.jobId,f.requestId,f.head.sequence,f.head.hash,f.jobSha256,f.claimSha256]);
 if(rows.length!==1||!rows[0].observation)deny();
 const o=rows[0].observation;assert.deepEqual(o.committed,f);
 for(const k of ['pid','xid','database','serverStartedUs'])if(typeof o[k]!=='string'||!/^[1-9][0-9]*$/.test(o[k]))deny();
 if(typeof o.vxid!=='string'||!/^[1-9][0-9]*\/[1-9][0-9]*$/.test(o.vxid))deny();return o;
}
const identitySQL="SELECT pg_backend_pid()::text AS pid,(pg_current_xact_id()::text::numeric % 4294967296)::text AS xid,(SELECT oid FROM pg_database WHERE datname=current_database())::text AS database,(extract(epoch FROM pg_postmaster_start_time())*1000000)::bigint::text AS \"serverStartedUs\",l.virtualtransaction AS vxid FROM pg_locks l WHERE l.locktype='transactionid' AND l.pid=pg_backend_pid() AND l.mode='ExclusiveLock' AND l.granted AND l.transactionid::text=(pg_current_xact_id()::text::numeric % 4294967296)::text";
function bindPendingPool(pool,reader,scope,hooks={}){
 if(!scope||!['authorityId','storeId','jobId','requestId'].every(k=>uuid(scope[k]))||Object.keys(scope).length!==4)deny();
 return {async connect(){
  const db=await pool.connect();let facts,identity,started=false,ended=false;
  async function check(stage){
   if(!started||ended||!facts||!identity)deny();
   const local=(await db.query(identitySQL)).rows;if(local.length!==1)deny();assert.deepEqual(local[0],identity);
   const observation=await observe(reader,facts);assert.deepEqual(observation,{committed:facts,...identity});
   await hooks.observed?.(stage,observation);
  }
  return {async query(s,v){
   if(typeof s!=='string'||ended)deny();
   if(s==='BEGIN'){if(started)deny();const r=await db.query(s,v);started=true;return r;}
   if(!started)deny();
   if(s.startsWith('SET LOCAL ')&&!facts)return db.query(s,v);
   if(s==='SELECT helper_selection.read_pending_transfer_job($1,$2,$3) AS record'){
    assert.deepEqual(v,[scope.authorityId,scope.jobId,scope.requestId]);
    if(facts)await check('BEFORE_READ');const r=await db.query(s,v);
    if(!facts){
     if(r.rows.length!==1)deny();facts=committed(r.rows[0].record,scope);
     for(const keys of markerPairs(facts)){const m=await db.query('SELECT pg_try_advisory_xact_lock($1::integer,$2::integer) AS held',keys);if(m.rows[0]?.held!==true)deny();}
     const id=await db.query(identitySQL);if(id.rows.length!==1)deny();identity=Object.freeze(id.rows[0]);await check('INITIAL_COMMITTED_READ');
    }else await check('AFTER_READ');
    return r;
   }
   if(s==='SELECT helper_selection.stage_pending_transfer_job($1::jsonb,$2,$3,$4) AS head'){
    await check('BEFORE_STAGE');const t=JSON.parse(v[0]);
    if(t.authorityId!==facts.authorityId||t.storeId!==facts.storeId||t.jobId!==facts.jobId||t.requestId!==facts.requestId||t.jobSha256!==facts.jobSha256||t.claimSha256!==facts.claimSha256||t.previousSequence!==facts.head.sequence||t.previousHash!==facts.head.hash||sha(v[1])!==facts.jobSha256||sha(v[2])!==facts.claimSha256)deny();
    const r=await db.query(s,v);
    // Deliberately observe original committed rows again, not the staged row.
    await hooks.afterStage?.(identity,facts,r);await check('AFTER_UNCOMMITTED_STAGE');return r;
   }
   if(s==='COMMIT'){await check('BEFORE_COMMIT');await hooks.beforeCommit?.(identity,facts);const r=await db.query(s,v);ended=true;await hooks.afterCommit?.();return r;}
   if(s==='ROLLBACK'){const r=await db.query(s,v);ended=true;return r;}
   deny();
  },release(d){ended=true;db.release(d);}};
 }};
}
module.exports={bindPendingPool,committed,markerPairs,observe,observeSQL};
