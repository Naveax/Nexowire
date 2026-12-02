"""R3 checkpoint custody only: no witness/consent/ACK/native authority.
Deploy outside provider restore domain. Explicit operator enrollment only.
Durable authority-wide hold is never expired or recovered automatically.
"""
import contextlib, secrets, sqlite3, ssl, http.client, json, socket, threading, time
from pathlib import Path
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from provider import canonical, parse, exact, uid, digest, seq, head, need, sha, Denied, MAX

DOMAIN='nexowire.provider.external-checkpoint.v1'
FIELDS='tenantId authorityId storeId deviceId installationLineageId'
ROLES=('witness','directory')
ACTIONS=('ACQUIRE','PREPARE','CONFIRM','RELEASE','ABORT_UNPREPARED','CHECK_PEER')
DDL='''CREATE TABLE authority(tenant TEXT NOT NULL, authority TEXT NOT NULL, store TEXT NOT NULL,
 token TEXT, holder TEXT, role TEXT, device TEXT, lineage TEXT, confirmed INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(authority,store), CHECK(confirmed IN (0,1)),
 CHECK((token IS NULL AND holder IS NULL AND role IS NULL AND device IS NULL AND lineage IS NULL AND confirmed=0) OR
 (token IS NOT NULL AND holder IS NOT NULL AND role IS NOT NULL AND device IS NOT NULL AND lineage IS NOT NULL))) STRICT;
CREATE TABLE checkpoint( authority TEXT NOT NULL, store TEXT NOT NULL, role TEXT NOT NULL,
 device TEXT NOT NULL, lineage TEXT NOT NULL, seq INTEGER NOT NULL CHECK(seq>=1), hash TEXT NOT NULL,
 pending_seq INTEGER, pending_hash TEXT, PRIMARY KEY(authority,store,role,device,lineage),
 UNIQUE(authority,store,role),
 FOREIGN KEY(authority,store) REFERENCES authority(authority,store),
 CHECK((pending_seq IS NULL AND pending_hash IS NULL) OR (pending_seq=seq+1 AND pending_hash IS NOT NULL))) STRICT;'''

def scope(v):
    need(exact(v,FIELDS) and all(uid(v[k]) for k in FIELDS.split())); return dict(v)

def cp(v):
    head(v); need(seq(v['sequence'],True));return int(v['sequence']),v['hash']

def key(s): return s['authorityId'],s['storeId']
def slot(s,role): return (*key(s),role,s['deviceId'],s['installationLineageId'])

class _AcquireBusy(Exception): pass

class CheckpointStore:
    def __init__(self,path): self.path=Path(path).resolve()
    def create(self):
        # Offline operator only. Existing storage is never reset.
        import os
        fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        with contextlib.closing(sqlite3.connect(self.path,isolation_level=None)) as db:
            need(db.execute('PRAGMA journal_mode=WAL').fetchone()[0]=='wal');db.execute('PRAGMA synchronous=FULL');db.executescript(DDL)
    @contextlib.contextmanager
    def txn(self):
        need(self.path.is_file())
        with contextlib.closing(sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=1)) as db:
            need(db.execute('PRAGMA journal_mode').fetchone()[0]=='wal');db.execute('PRAGMA synchronous=FULL');need(db.execute('PRAGMA synchronous').fetchone()[0]==2)
            db.execute('PRAGMA foreign_keys=ON');db.execute('PRAGMA trusted_schema=OFF');db.execute('BEGIN IMMEDIATE')
            try:
                yield db;db.execute('COMMIT')
            except BaseException:
                if db.in_transaction: db.execute('ROLLBACK')
                raise
    def enroll(self,s,role,checkpoint):
        # Explicit offline administrative action, from independently verified
        # genesis/migration evidence. No HTTP enrollment, replace or reset.
        # One checkpoint per authority/store/role: R2 is single-instance,
        # never allow a second independently advancing witness.
        s=scope(s);need(role in ROLES);n,h=cp(checkpoint)
        with self.txn() as db:
            row=db.execute('SELECT tenant,token FROM authority WHERE authority=? AND store=?',key(s)).fetchone()
            if row is None: db.execute('INSERT INTO authority(tenant,authority,store) VALUES(?,?,?)',(s['tenantId'],*key(s)))
            else: need(row==(s['tenantId'],None))
            db.execute('INSERT INTO checkpoint(authority,store,role,device,lineage,seq,hash) VALUES(?,?,?,?,?,?,?)',(*slot(s,role),n,h))
    def apply(self,q,principal):
        # Bounded server-side wait for a *pre-mutation* busy hold. Never
        # retry an attempted update, a lost reply, PREPARE, or CONFIRM.
        deadline=time.monotonic()+0.4
        while True:
            try:return self._apply_once(q,principal,deadline)
            except _AcquireBusy:
                need(time.monotonic()<deadline);time.sleep(0.01)
    def _apply_once(self,q,principal,deadline):
        need(digest(principal) and exact(q,'domain action nonce scope role checkpoint token') and q['domain']==DOMAIN and digest(q['nonce']))
        s=scope(q['scope']);role=q['role'];act=q['action'];token=q['token'];n,h=cp(q['checkpoint']);need(role in ROLES and act in ACTIONS)
        with self.txn() as db:
            a=db.execute('SELECT tenant,token,holder,role,device,lineage,confirmed FROM authority WHERE authority=? AND store=?',key(s)).fetchone()
            row=db.execute('SELECT seq,hash,pending_seq,pending_hash FROM checkpoint WHERE authority=? AND store=? AND role=? AND device=? AND lineage=?',slot(s,role)).fetchone()
            need(a is not None and a[0]==s['tenantId'] and row is not None)
            if act=='ACQUIRE':
                need(token is None and time.monotonic()<deadline)
                if a[1] is not None:raise _AcquireBusy()
                need(row==(n,h,None,None));token=secrets.token_hex(32)
                changed=db.execute('UPDATE authority SET token=?,holder=?,role=?,device=?,lineage=?,confirmed=0 WHERE authority=? AND store=? AND tenant=? AND token IS NULL',(token,principal,role,s['deviceId'],s['installationLineageId'],*key(s),s['tenantId'])).rowcount;need(changed==1)
            else:
                need(digest(token) and a[1:6]==(token,principal,role,s['deviceId'],s['installationLineageId']))
                if act=='CHECK_PEER':
                    # Caller holds its own role; the peer checkpoint must be
                    # exact and have no unresolved PREPARE. No peer mutation.
                    need(a[6]==0 and row[2:]==(None,None))
                    other='directory' if role=='witness' else 'witness'
                    peer=db.execute('SELECT seq,hash,pending_seq,pending_hash FROM checkpoint WHERE authority=? AND store=? AND role=? AND device=? AND lineage=?',slot(s,other)).fetchone()
                    need(peer==(n,h,None,None))
                elif act=='PREPARE':
                    need(a[6]==0 and row[2:] == (None,None) and n==row[0]+1 and h!=row[1])
                    changed=db.execute('UPDATE checkpoint SET pending_seq=?,pending_hash=? WHERE authority=? AND store=? AND role=? AND device=? AND lineage=? AND seq=? AND hash=? AND pending_seq IS NULL',(n,h,*slot(s,role),row[0],row[1])).rowcount;need(changed==1)
                elif act=='CONFIRM':
                    need(a[6]==0)
                    if row[2:]!=(None,None):
                        need(row[2:]==(n,h));changed=db.execute('UPDATE checkpoint SET seq=?,hash=?,pending_seq=NULL,pending_hash=NULL WHERE authority=? AND store=? AND role=? AND device=? AND lineage=? AND pending_seq=? AND pending_hash=?',(n,h,*slot(s,role),n,h)).rowcount;need(changed==1)
                    else:need(row==(n,h,None,None))
                    need(db.execute('UPDATE authority SET confirmed=1 WHERE authority=? AND store=? AND token=? AND confirmed=0',(*key(s),token)).rowcount==1)
                elif act=='ABORT_UNPREPARED':
                    # Exact old checkpoint, same holder, no PREPARE or CONFIRM.
                    need(a[6]==0 and row==(n,h,None,None))
                    need(db.execute('UPDATE authority SET token=NULL,holder=NULL,role=NULL,device=NULL,lineage=NULL,confirmed=0 WHERE authority=? AND store=? AND token=? AND confirmed=0',(*key(s),token)).rowcount==1)
                else:
                    need(a[6]==1 and row==(n,h,None,None))
                    need(db.execute('UPDATE authority SET token=NULL,holder=NULL,role=NULL,device=NULL,lineage=NULL,confirmed=0 WHERE authority=? AND store=? AND token=? AND confirmed=1',(*key(s),token)).rowcount==1)
            return {'domain':DOMAIN,'action':act,'nonce':q['nonce'],'requestSha256':sha(canonical(q)),'scope':s,'role':role,'checkpoint':q['checkpoint'],'token':token,'status':'CHECKPOINT_CUSTODY_ONLY'}

class RemoteCheckpoint:
    def __init__(self,endpoint,ca,certificate,private_key,server_pin):
        u=urlsplit(endpoint);need(u.scheme=='https' and u.hostname and u.port and u.path=='/v1/checkpoint' and not (u.username or u.password or u.query or u.fragment) and digest(server_pin))
        self.host=u.hostname;self.port=u.port;self.path=u.path;self.pin=server_pin
        self.tls=ssl.create_default_context(cafile=ca);self.tls.minimum_version=self.tls.maximum_version=ssl.TLSVersion.TLSv1_3;self.tls.load_cert_chain(certificate,private_key)
    def call(self,act,s,role,checkpoint,token=None):
        q={'domain':DOMAIN,'action':act,'nonce':secrets.token_hex(32),'scope':scope(s),'role':role,'checkpoint':checkpoint,'token':token};raw=canonical(q)
        with contextlib.closing(http.client.HTTPSConnection(self.host,self.port,context=self.tls,timeout=0.75)) as conn:
            conn.connect();need(conn.sock.version()=='TLSv1.3');cert=x509.load_der_x509_certificate(conn.sock.getpeercert(binary_form=True));need(sha(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))==self.pin)
            conn.request('POST',self.path,body=raw,headers={'Content-Type':'application/json','Connection':'close'});res=conn.getresponse();need(res.status==200 and res.getheader('Content-Type')=='application/json');out=parse(res.read(MAX+1))
        need(exact(out,'domain action nonce requestSha256 scope role checkpoint token status') and out['domain']==DOMAIN and out['status']=='CHECKPOINT_CUSTODY_ONLY' and out['requestSha256']==sha(raw) and all(out[k]==q[k] for k in ('action','nonce','scope','role','checkpoint')) and digest(out['token']))
        need(act=='ACQUIRE' or out['token']==token);return out['token']

class CheckpointServer(ThreadingHTTPServer):
    daemon_threads=True;request_queue_size=16
    def __init__(self,address,store,tls,principals):
        self.store=store;self.tls=tls;self.principals=principals;self.slots=threading.BoundedSemaphore(16);super().__init__(address,CheckpointHandler)
    def get_request(self):
        s,a=super().get_request();s.settimeout(1)
        try:return self.tls.wrap_socket(s,server_side=True),a
        except BaseException:s.close();raise
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):request.close();return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()
    def handle_error(self,*args):pass

class CheckpointHandler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def setup(self):
        super().setup();self.connection.settimeout(1)
        def expire():
            with contextlib.suppress(OSError):self.connection.shutdown(socket.SHUT_RDWR)
        self.deadline=threading.Timer(2.0,expire);self.deadline.daemon=True;self.deadline.start()
    def finish(self):
        self.deadline.cancel();super().finish()
    def do_POST(self):
        self.close_connection=True
        try:
            need(self.path=='/v1/checkpoint' and self.connection.version()=='TLSv1.3' and self.headers.get_all('Content-Type')==['application/json'] and not any(self.headers.get_all(x) for x in ('Transfer-Encoding','Content-Encoding','Expect')))
            lens=self.headers.get_all('Content-Length');need(lens is not None and len(lens)==1 and lens[0].isascii() and lens[0].isdigit() and len(lens[0])<=5);n=int(lens[0]);need(0<n<=MAX)
            raw=self.rfile.read(n);need(len(raw)==n);q=parse(raw);fp=sha(self.connection.getpeercert(binary_form=True))
            need((q.get('scope'),q.get('role')) in self.server.principals.get(fp,[]));out=canonical(self.server.store.apply(q,fp));status=200
        except Exception:out=b'{"error":"unavailable"}';status=503
        try:
            self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(out)));self.send_header('Connection','close');self.end_headers();self.wfile.write(out)
        except OSError:pass

def server_from_config(c):
    need(exact(c,'databasePath bind port tls principals') and Path(c['databasePath']).is_absolute() and type(c['port']) is int and 1<=c['port']<=65535)
    import ipaddress
    need(not ipaddress.ip_address(c['bind']).is_unspecified)
    tls=c['tls'];need(exact(tls,'certificateFile keyFile clientCaFile'));ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(tls['certificateFile'],tls['keyFile']);ctx.load_verify_locations(cafile=tls['clientCaFile']);ctx.options|=ssl.OP_NO_TICKET
    principals={};need(isinstance(c['principals'],list) and 0<len(c['principals'])<=256)
    for p in c['principals']:
        need(exact(p,'certificateSha256 scope role') and digest(p['certificateSha256']) and p['role'] in ROLES);v=(scope(p['scope']),p['role']);lst=principals.setdefault(p['certificateSha256'],[]);need(v not in lst);lst.append(v)
    store=CheckpointStore(c['databasePath'])
    with store.txn() as db: db.execute('SELECT tenant FROM authority LIMIT 1').fetchall()
    return CheckpointServer((c['bind'],c['port']),store,ctx,principals)

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--config',required=True);args=p.parse_args();s=server_from_config(json.loads(Path(args.config).read_text()))
    try:s.serve_forever()
    finally:s.server_close()
