'use strict';
const readline=require('node:readline');
const steps=[];let last=Date.now();const end=process.hrtime.bigint()+250000000n;
while(process.hrtime.bigint()<end){const n=Date.now();if(n>last)steps.push(n-last);last=n;}
steps.sort((a,b)=>a-b);
console.log(JSON.stringify({node:process.version,uv:process.versions.uv,v8:process.versions.v8,positiveStepsMs:{min:steps[0],median:steps[Math.floor(steps.length/2)],p95:steps[Math.floor((steps.length-1)*.95)],max:steps.at(-1)}}));
readline.createInterface({input:process.stdin,terminal:false}).on('line',line=>{
 const nodeMs=Date.now(),issuedMs=Number(line);
 console.log(JSON.stringify({nodeMs,issuedMs}));
});
