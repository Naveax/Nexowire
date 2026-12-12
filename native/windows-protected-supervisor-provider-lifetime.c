/* V8 private provider lifecycle gate. Common AI02 ABI is unchanged.
 * Enrollment shape is not authority. Only nx_host_owner_prestart can
 * authenticate the retained manifest/runtime; no status-based fallback.
 */
typedef struct NX_HOST_PROVIDER_LIFETIME {
  struct NX_HOST_PROVIDER_LIFETIME *self;
  DWORD thread;
  const NX_HOST_AUTHORITY_V1 *original;
  NX_HOST_AUTHORITY_V1 snapshot;
  void *opaque;
  BOOL admitted,failed;
} NX_HOST_PROVIDER_LIFETIME;
static BOOL nx_host_provider_shape(const NX_HOST_AUTHORITY_V1 *a){
  return a&&a->abi==NX_HOST_AUTHORITY_ABI&&a->size==sizeof(*a)&&
    a->prestart&&a->dispatch&&a->receiver&&a->peer&&a->terminal&&
    a->writer_origin&&a->stage_creation&&a->stage_fence;
}
static BOOL nx_host_provider_lifetime_bind(NX_HOST_PROVIDER_LIFETIME *p,
    const NX_HOST_AUTHORITY_V1 *a,void *opaque){
  if(!p||p->self||!opaque||!nx_host_provider_shape(a))return FALSE;
  p->self=p;p->thread=GetCurrentThreadId();p->original=a;p->snapshot=*a;p->opaque=opaque;
  return TRUE;
}
static BOOL nx_host_provider_lifetime_live(NX_HOST_PROVIDER_LIFETIME *p){
  if(!p||p->self!=p||p->thread!=GetCurrentThreadId()||p->failed)return FALSE;
  const NX_HOST_AUTHORITY_V1 *a=p->original,*b=&p->snapshot;
  if(!nx_host_provider_shape(a)||a->abi!=b->abi||a->size!=b->size||
     a->prestart!=b->prestart||a->dispatch!=b->dispatch||a->receiver!=b->receiver||
     a->peer!=b->peer||a->terminal!=b->terminal||a->writer_origin!=b->writer_origin||
     a->stage_creation!=b->stage_creation||a->stage_fence!=b->stage_fence){
    p->failed=TRUE;return FALSE;
  }
  return TRUE;
}
static BOOL nx_host_provider_lifetime_prestart(NX_HOST_PROVIDER_LIFETIME *p,
    NX_HOST_OWNER *o,const NX_HOST_PRESTART_ENROLLMENT *e){
  if(!nx_host_provider_lifetime_live(p)||p->admitted||!nx_host_address_live(o))return FALSE;
  if(!nx_host_owner_prestart(o,e,&p->snapshot,p->opaque))return FALSE;
  if(!nx_host_provider_lifetime_live(p)||o->authority!=&p->snapshot||
     o->authority_opaque!=p->opaque||o->phase!=NX_HOST_ADMITTED||
     !nx_host_runtime_paths_live(o,TRUE))return nx_host_defer(o);
  p->admitted=TRUE;return TRUE;
}
static BOOL nx_host_provider_lifetime_owner(NX_HOST_PROVIDER_LIFETIME *p,NX_HOST_OWNER *o){
  return nx_host_provider_lifetime_live(p)&&nx_host_address_live(o)&&
    o->authority==&p->snapshot&&o->authority_opaque==p->opaque;
}
