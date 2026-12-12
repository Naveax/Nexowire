import test from 'node:test';
import assert from 'node:assert/strict';
import {guardProtectedTransferRuntime} from '../../src/agent/protected-transfer-startup.js';
import {ProtectedRuntimeDrain} from '../../src/agent/protected-runtime-drain.js';

// Local callback ordering only: no OS effect, production signer or terminal grant.
type Guard=Parameters<typeof guardProtectedTransferRuntime>[1];
type Args=Parameters<Guard>;
const b=Object.freeze({id:'fixture-job'}) as Args[0];
const l=Object.freeze({epoch:1,token:'fixture-only'}) as Args[1];
const claim=Object.freeze({}) as Args[3];
const intent=(kind:'write'|'publish')=>Object.freeze({kind,requestId:'fixture-request',epoch:1}) as Args[2];
const guard:Guard=async(_b,_l,_p,_c,effect,_data,settle)=>{await effect();await settle();};
test('finish runs after settlement inside the same guarded callback and before return',async()=>{
  const drain=new ProtectedRuntimeDrain(),order:string[]=[];
  let held=false;
  const owner:Guard=async(_b,_l,_p,_c,effect,_data,settle)=>{
    held=true;try{await effect();await settle();order.push('guard-return');}finally{held=false;}
  };
  const p=intent('publish');
  await guardProtectedTransferRuntime(drain,owner,async()=>{},async(x,y)=>{
    assert(held);assert.equal(x,b);assert.equal(y,p);order.push('finish');
  })(b,l,p,claim,async()=>{order.push('effect');},undefined,async()=>{order.push('settlement');});
  assert.deepEqual(order,['effect','settlement','finish','guard-return']);
  await drain.wait();
});
test('lost settlement never invokes finish and permanently poisons local drain',async()=>{
  const drain=new ProtectedRuntimeDrain();let finishes=0;
  await assert.rejects(guardProtectedTransferRuntime(drain,guard,undefined,async()=>{finishes++;})
    (b,l,intent('publish'),claim,async()=>{},undefined,async()=>{throw Error('settlement lost');}),/settlement lost/);
  assert.equal(finishes,0);
  await assert.rejects(drain.wait(),/PROTECTED_RUNTIME_DRAIN_UNKNOWN/);
});
test('failed authenticated finish cannot return successful admission or clean drain',async()=>{
  const drain=new ProtectedRuntimeDrain();let settled=0;
  await assert.rejects(guardProtectedTransferRuntime(drain,guard,undefined,async()=>{throw Error('finish lost');})
    (b,l,intent('publish'),claim,async()=>{},undefined,async()=>{settled++;}),/finish lost/);
  assert.equal(settled,1);
  await assert.rejects(drain.wait(),/PROTECTED_RUNTIME_DRAIN_UNKNOWN/);
});
test('write callback keeps payload and settlement without closing publication writer',async()=>{
  const drain=new ProtectedRuntimeDrain();let finishes=0,settled=0;
  const owner:Guard=async(_b,_l,_p,_c,effect,data,settle)=>{assert.equal(data,'');await effect();await settle();};
  await guardProtectedTransferRuntime(drain,owner,undefined,async()=>{finishes++;})
    (b,l,intent('write'),claim,async()=>{},'',async()=>{settled++;});
  assert.equal(finishes,0);assert.equal(settled,1);
  await drain.wait();
});
