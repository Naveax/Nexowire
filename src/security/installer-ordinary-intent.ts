import {createHash} from 'node:crypto';
import type {OrdinaryWriterOperation} from './recovery-provider-runtime-admission.js';

// Independent equality check for the exact AI05 binary codec. Inputs must be
// obtained by a protected composition from enrolled original state and held,
// authenticated release artifacts. Equality is not provenance or permission.
const deny=():never=>{throw Error('INSTALLER_ORIGINAL_INTENT_DENIED');};
const hash=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)&&v!=='0'.repeat(64);
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(v)&&v!=='00000000-0000-0000-0000-000000000000';
const sha=(v:Buffer)=>createHash('sha256').update(v).digest('hex');
function exact(v:unknown,keys:readonly string[]):v is Record<string,unknown>{
  return v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
}
const bound=['registrationSha256','fileIdentitySha256','ledgerEvidenceSha256','policySha256'] as const;
const code=Object.freeze({install:1,update:2,uninstall:3});
export type InstallerOriginalBinding=Readonly<{action:keyof typeof code;attemptId:string;operationNonce:string;
 registrationSha256:string;fileIdentitySha256:string;ledgerEvidenceSha256:string;policySha256:string;releaseSetSha256:string}>;
export type InstallerEnrolledOriginal=Readonly<Pick<InstallerOriginalBinding,'action'|'attemptId'|'operationNonce'|typeof bound[number]>&{
 // Exact AI05 order: self,target,rollback,target manifest/signature/zip,
 // rollback manifest/signature/zip,target inventory/signature,rollback inventory/signature.
 releaseFileSha256:readonly string[];head:OrdinaryWriterOperation['head']}>;
export function verifyInstallerOrdinaryIntent(binding:unknown,operation:OrdinaryWriterOperation,original:InstallerEnrolledOriginal){
  if(!exact(binding,['action','attemptId','operationNonce',...bound,'releaseSetSha256'])||
    typeof binding.action!=='string'||!Object.hasOwn(code,binding.action)||!uuid(binding.attemptId)||!hash(binding.operationNonce)||
    !hash(binding.releaseSetSha256)||!bound.every(k=>hash(binding[k])&&binding[k]===original[k])||
    binding.action!==original.action||binding.attemptId!==original.attemptId||binding.operationNonce!==original.operationNonce||
    !Array.isArray(original.releaseFileSha256)||original.releaseFileSha256.length!==13||
    !Array.from(original.releaseFileSha256).every(hash))return deny();
  const releases=sha(Buffer.concat([Buffer.from('nexowire.installer.release-set.v1\0'),...original.releaseFileSha256.map(h=>Buffer.from(h,'hex'))]));
  if(releases!==binding.releaseSetSha256)return deny();
  const intent=sha(Buffer.concat([Buffer.from('nexowire.installer.original-intent.v1\0'),Buffer.from([code[binding.action as keyof typeof code]]),
    Buffer.from(binding.attemptId,'ascii'),...['operationNonce',...bound,'releaseSetSha256'].map(k=>Buffer.from(binding[k] as string,'hex'))]));
  const h=operation?.head;
  if(!exact(operation,['writer','operationId','operationNonce','intentSha256','head'])||
    operation.writer!=='MANUAL'||operation.operationId!==binding.attemptId||operation.operationNonce!==binding.operationNonce||
    operation.intentSha256!==intent||!exact(h,['sequence','hash'])||typeof h.sequence!=='string'||
    !/^(0|[1-9][0-9]{0,18})$/.test(h.sequence)||BigInt(h.sequence)>9223372036854775807n||!hash(h.hash)||
    h.sequence!==original.head.sequence||h.hash!==original.head.hash)return deny();
  // Never cached as a permit, never invokes reservation, effect or settlement.
  return Object.freeze({status:'INSTALLER_INTENT_MATCHED_STATUS_ONLY' as const,intentSha256:intent,reservationStarted:false as const,effectAuthorized:false as const});
}
