/* Private binding adapter for the existing AI01 supervisor, never an issuer.
 * The protected caller must authenticate original scope, ledger evidence,
 * enrollment, request and peer identity BEFORE calling these functions.
 * No caller-controlled CLI/IPC or status receipt can grant mutation here.
 */
#ifndef NX_INSTALLER_SUPERVISOR_BINDING_H
#define NX_INSTALLER_SUPERVISOR_BINDING_H
typedef struct NX_INSTALLER_ORIGINAL_INTENT {
  BYTE action; /* 1 clean install, 2 update, 3 coordinated uninstall.
                 Historical rollback keeps original forward action. */
  char attempt_id[37];
  BYTE nonce[32],registration[32],file_identity[32],ledger_evidence[32],
       policy[32],release_set[32];
} NX_INSTALLER_ORIGINAL_INTENT;
static BOOL nx_installer_sha256(const BYTE *data,DWORD size,BYTE digest[32]){
  BCRYPT_ALG_HANDLE alg=NULL;BCRYPT_HASH_HANDLE hash=NULL;BOOL ok=FALSE;
  if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,NULL,0)<0||
     BCryptCreateHash(alg,&hash,NULL,0,NULL,0,0)<0||
     BCryptHashData(hash,(PUCHAR)data,size,0)<0||BCryptFinishHash(hash,digest,32,0)<0)goto done;
  ok=TRUE;
done:
  if(hash)BCryptDestroyHash(hash);
  if(alg)BCryptCloseAlgorithmProvider(alg,0);
  return ok;
}
static BOOL nx_installer_attempt_valid(const char id[37]){
  BOOL nonzero=FALSE;
  if(id[36]!=0)return FALSE;
  for(size_t i=0;i<36;i++){
    if(i==8||i==13||i==18||i==23){if(id[i]!='-')return FALSE;}
    else if((id[i]>='0'&&id[i]<='9')||(id[i]>='a'&&id[i]<='f')){if(id[i]!='0')nonzero=TRUE;}
    else return FALSE;
  }
  return nonzero;
}
static BOOL nx_installer_release_digest(const NX_INSTALLER_RELEASE_CUSTODY *c,BYTE digest[32]){
  static const char domain[]="nexowire.installer.release-set.v1";
  BYTE data[sizeof(domain)+NX_INSTALLER_RELEASE_FILES*32U];
  if(!c||!c->active||c->failed||c->complete)return FALSE;
  memcpy(data,domain,sizeof(domain));memcpy(data+sizeof(domain),c->hashes,sizeof(c->hashes));
  return nx_installer_sha256(data,(DWORD)sizeof(data),digest);
}
static BOOL nx_installer_intent_digest(const NX_INSTALLER_ORIGINAL_INTENT *b,BYTE digest[32]){
  static const char domain[]="nexowire.installer.original-intent.v1";
  BYTE data[sizeof(domain)+1+36+6*32];size_t offset=sizeof(domain);
  if(!b||b->action<1||b->action>3||!nx_installer_attempt_valid(b->attempt_id)||
    !nx_ordinary_nonzero(b->nonce)||!nx_ordinary_nonzero(b->registration)||
    !nx_ordinary_nonzero(b->file_identity)||!nx_ordinary_nonzero(b->ledger_evidence)||
    !nx_ordinary_nonzero(b->policy)||!nx_ordinary_nonzero(b->release_set))return FALSE;
  memcpy(data,domain,sizeof(domain));data[offset++]=b->action;
  memcpy(data+offset,b->attempt_id,36);offset+=36;
  memcpy(data+offset,b->nonce,32);offset+=32;
  memcpy(data+offset,b->registration,32);offset+=32;
  memcpy(data+offset,b->file_identity,32);offset+=32;
  memcpy(data+offset,b->ledger_evidence,32);offset+=32;
  memcpy(data+offset,b->policy,32);offset+=32;
  memcpy(data+offset,b->release_set,32);
  return nx_installer_sha256(data,(DWORD)sizeof(data),digest);
}
static BOOL nx_installer_original_match(const NX_INSTALLER_RELEASE_CUSTODY *c,
    const NX_INSTALLER_ORIGINAL_INTENT *b,const BYTE nonce[32],const BYTE intent[32]){
  BYTE releases[32],computed[32];
  return b&&nonce&&intent&&nx_installer_release_digest(c,releases)&&
    !memcmp(releases,b->release_set,32)&&!memcmp(b->nonce,nonce,32)&&
    nx_installer_intent_digest(b,computed)&&!memcmp(computed,intent,32);
}
/* These functions replace (not duplicate) the corresponding R5/R6 stage
 * assertion: the AI01 supervisor performs the actual descriptor ACL,
 * enrolled identity, local writer lock and ordered stage check. */
static BOOL nx_installer_supervisor_ordinary(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_PROTECTED_SUPERVISOR *s,const NX_INSTALLER_ORIGINAL_INTENT *b,DWORD stage,
    const BYTE request[32],const BYTE principal[32],BOOL cancelled){
  if(!s||s->mode!=NX_SUPERVISOR_ORDINARY||s->role!=NX_SUPERVISOR_MANUAL||
     !nx_installer_release_live(c,cancelled)||
     !nx_installer_original_match(c,b,s->ordinary.binding.operation_nonce,s->ordinary.binding.intent)||
     memcmp(b->registration,s->enrollment.registration_sha256,32)||
     !nx_installer_bind_ordinary(c,&s->r5,&s->ordinary,stage,request,principal))
    goto fail;
  if(stage==NX_R5_STAGE_COUNT){
    if(!nx_supervisor_rpc_end(s,request,principal))goto fail;
    c->active=FALSE;c->complete=TRUE;return TRUE;
  }
  if(nx_supervisor_rpc_stage(s,stage,request,principal))return TRUE;
fail:
  nx_supervisor_fail(s);return nx_installer_release_fail(c);
}
static BOOL nx_installer_supervisor_history(NX_INSTALLER_RELEASE_CUSTODY *c,
    NX_PROTECTED_SUPERVISOR *s,const NX_INSTALLER_ORIGINAL_INTENT *b,DWORD stage,
    const NX_R6_HISTORY_BINDING *historical,BOOL cancelled){
  /* Current reconciliation registration is NOT the immutable original
   * registration; the actual provider must verify both independently. */
  if(!s||s->mode!=NX_SUPERVISOR_HISTORICAL||s->role!=NX_SUPERVISOR_MANUAL||!historical||
     !nx_installer_release_live(c,cancelled)||
     !nx_installer_original_match(c,b,historical->operation_nonce,historical->intent)||
     !nx_installer_bind_history(c,&s->history,stage,historical))
    goto fail;
  if(stage==NX_R6_HISTORY_STAGES){
    if(!nx_supervisor_history_end(s,historical))goto fail;
    c->active=FALSE;c->complete=TRUE;return TRUE;
  }
  if(nx_supervisor_history_stage(s,stage,historical))return TRUE;
fail:
  nx_supervisor_fail(s);return nx_installer_release_fail(c);
}
#endif
