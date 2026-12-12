// Disposable native producer execution; no authority or ACK fixture.
import {createRequire} from 'node:module';
import {write,read,fstat,fsync} from 'node:fs';
import {promisify} from 'node:util';
import {createInterface} from 'node:readline';
const n=createRequire(import.meta.url)(process.argv[2]);
const input=createInterface({input:process.stdin,crlfDelay:Infinity})[Symbol.asyncIterator]();
const next=async()=>{const r=await input.next();if(r.done)throw Error('fixture EOF');return r.value;};
if(await next()!=='CREATE')throw Error('start');
const a=n.create(process.argv[3]);n.assertLive();
console.log(JSON.stringify({...a,handle:String(a.handle),creation100ns:String(a.creation100ns),volumeSerial:String(a.volumeSerial),fileId:a.fileId.toString('hex')}));
if(await next()!=='WRITE')throw Error('write');
const bytes=Buffer.from('canonical receipt fixture');
const w=await promisify(write)(a.fd,bytes,0,bytes.length,0);
if(w.bytesWritten!==bytes.length)throw Error('write extent');
await promisify(fsync)(a.fd);n.assertLive();
const s=await promisify(fstat)(a.fd);const b=Buffer.alloc(bytes.length);
const v=await promisify(read)(a.fd,b,0,b.length,0);
if(s.size!==bytes.length||v.bytesRead!==b.length||!b.equals(bytes))throw Error('readback');
console.log('WRITTEN');
if(await next()!=='LOST_ACK')throw Error('lost ack');
// No release call on ambiguous response; original remains live until host
// explicitly terminates the disposable test process.
n.assertLive();console.log('RETAINED');
await next();
