// Acceptance-only product entrypoint, actual AI02 runtime + composition.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync} from 'node:crypto';
import {PassThrough} from 'node:stream';
import {ProtectedRecoveryRuntimeAdmission,ProtectedSupervisorStatusPipe} from '../../src/security/recovery-provider-runtime-admission.js';
import {ProtectedRecoveryWitnessReadback} from '../../src/security/recovery-provider-readback.js';
import {prepareR6AuthenticatedInstallerObserverCorrespondence} from '../../src/security/recovery-r5-runtime-composition.js';
const i=JSON.parse(readFileSync(0,'utf8')),c=i.config,r=c.registration,w=new ProtectedRecoveryWitnessReadback(i.witness);
c.evidence.witness=w;
const out=new PassThrough();let bytes=0;out.on('data',x=>bytes+=x.length);
const pipe=new ProtectedSupervisorStatusPipe(new PassThrough(),out);c.durableOperations.supervisorStatusPipe=pipe;
const pub=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'pem'}).toString();
const forbidden=()=>assert.fail('unexpected writer or legacy callback'),db={host:'127.0.0.1',port:5432,database:'lab',caPem:c.directory.caPem};
try{
 const provider=new ProtectedRecoveryRuntimeAdmission(c);
 const composition={core:{authorityId:r.authorityId,recoveryWitness:w,database:db,host:'127.0.0.1',port:15441,privateKeyPem:generateKeyPairSync('ed25519').privateKey.export({type:'pkcs8',format:'pem'}).toString(),nativeCompletion:{observerPublicKeyPem:pub()},verifyProvenance:forbidden,readProtectedBroker:forbidden,verifyOwnerRevocation:forbidden,verifyNativeDrain:forbidden,readNativeDrainProof:forbidden},
 transfer:{database:db,authority:{authorityId:r.authorityId,recoveryWitness:w},server:{authorityId:r.authorityId,verifyIndependentProvenance:forbidden}},
 selection:{database:db,authority:{scope:{authorityId:r.authorityId,deviceId:r.deviceId,ownerId:r.grantOwnerId,deviceEpoch:r.deviceEpoch,sessionEpoch:r.sessionEpoch,ownerEpoch:Number(r.ownerEpoch),generation:Number(r.generation)},legacyWitness:w,verifyProvenance:forbidden},nativeEvidence:{observerPublicKeyPem:pub()}},
 rollbackGuard:{observerPublicKeyPem:c.installerObserver.observer.publicKeyPem,approved:c.installerObserver.approved,requestProof:forbidden},
 transferHost:'127.0.0.1',transferPort:15442,selectionHost:'127.0.0.1',selectionPort:15443,startupScope:{ownerId:r.grantOwnerId,targetDeviceId:r.deviceId},verifyTransferRuntimeDrain:forbidden};
 const result=await prepareR6AuthenticatedInstallerObserverCorrespondence(composition,provider,i.input);
 assert.equal(result.status,'INSTALLER_LEDGER_SQLITE_CORRESPONDENCE_MATCHED_STATUS_ONLY');assert.equal(bytes,0);assert.equal(result.effectAuthorized,false);
 console.log(JSON.stringify(result));
}catch(e){console.error(e);process.exitCode=1;}finally{pipe.invalidate();}
