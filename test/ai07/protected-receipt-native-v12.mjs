// Actual addon + native clock in one disposable child per case.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {cases,exercise} from './protected-receipt-single-chain-v11.mjs';
assert.equal(process.platform,'win32');
const addonPath=path.resolve(process.argv[2]),modulePath=path.resolve(process.argv[3]),moduleSha256=process.argv[4];
if(!process.argv[5]){
 for(const mode of cases){
  const r=spawnSync(process.execPath,['--import','tsx',fileURLToPath(import.meta.url),addonPath,modulePath,moduleSha256,mode],{encoding:'utf8',timeout:15000,windowsHide:true});
  if(r.error)throw r.error;assert.equal(r.status,0,r.stdout+'\n'+r.stderr);assert.equal(r.stdout.trim(),'NX_V12_NATIVE_PASS '+mode);console.log(r.stdout.trim());
 }
 console.log('NX_V12_NATIVE_TOTAL '+cases.length);
}else{
 await exercise(process.argv[5],createRequire(import.meta.url)(addonPath),{modulePath,moduleSha256});
 console.log('NX_V12_NATIVE_PASS '+process.argv[5]);
}
