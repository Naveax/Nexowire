'use strict';
const {createRequire}=require('node:module'),readline=require('node:readline');
const p=process.env.NX_TEST_PRECISE_CLOCK_PATH;if(!p)throw Error('missing lab module');
const n=createRequire(p)(p);
readline.createInterface({input:process.stdin,terminal:false}).on('line',line=>{
 const old=Date.now(),now=n.nowMs();console.log(JSON.stringify({old,now,issued:Number(line)}));
});
