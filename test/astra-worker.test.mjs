import {test} from 'node:test';import assert from 'node:assert/strict';import worker from '../src/index.ts';
const saw=[];
const env={USERS:'astra:'+('A'.repeat(48)),COOKIE:'synthetic-only',ROOT_ID:'/pilot',ASTRA_ACCESS_AUD:'synthetic-aud',ASTRA_API_HOSTS:'www.terabox.com',DAV_STATE:{idFromName:name=>name,get:id=>({fetch:async(url,init)=>{saw.push({id,url,body:init?.body});return new Response(JSON.stringify({allowed:true}),{status:200});}})}};
const auth='Basic '+btoa(env.USERS);
const invoke=(request,config)=>worker.fetch(request,config,{access:{aud:'synthetic-aud'}});
globalThis.fetch=async()=>{throw Error('External network prohibited by mock');};
function req(path,method='GET',headers={},body){return new Request('https://example.test'+path,{method,headers,...(body===undefined?{}:{body})});}
test('worker fail-closes missing DO, missing explicit root, weak password, missing host allowlist',async()=>{for(const cfg of [{DAV_STATE:undefined},{ROOT_ID:'/'},{USERS:'a:short'},{ASTRA_API_HOSTS:undefined}])assert.equal((await invoke(req('/a','HEAD',{Authorization:auth}),{...env,...cfg})).status,503);});
test('worker unauthenticated DAV is 401, signed link rejected',async()=>{assert.equal((await invoke(req('/a'),env)).status,401);assert.equal((await invoke(req('/a?ot=invalid','GET',{Authorization:auth}),env)).status,403);assert.equal((await invoke(req('/.dav-login','POST',{Authorization:auth},'a=b'),env)).status,400);});
test('worker forbids mutation, viewer, traversal encoded separators, unauth quota failure',async()=>{for(const m of ['DELETE','MOVE','COPY','LOCK','MKCOL'])assert.equal((await invoke(req('/a',m,{Authorization:auth}),env)).status,405);assert.equal((await invoke(req('/a','GET',{Authorization:auth,Accept:'text/html'}),env)).status,403);assert.equal((await invoke(req('/a%2fb','GET',{Authorization:auth}),env)).status,400);assert.equal((await invoke(req('/a','GET',{Authorization:auth}),{...env,DAV_STATE:{idFromName:n=>n,get:()=>({fetch:async()=>new Response('',{status:429})})}})).status,429);});
test('worker rejects body size mismatch before upstream access',async()=>{const r=await invoke(req('/a','PUT',{Authorization:auth,'If-None-Match':'*','Content-Length':'2'},'123'),{...env,ASTRA_PILOT_WRITES:'YES'});assert.equal(r.status,413);});
test('worker uses durable budget and never includes auth or cookie in counter body',()=>{assert(saw.length>0);for(const i of saw){assert.equal(i.id,'astra4-budget');assert(!i.body.includes('synthetic-only'));assert(!i.body.includes(auth));assert.deepEqual(Object.keys(JSON.parse(i.body)).sort(),['auth','read','upload']);}});
import {TeraboxClient} from '../src/terabox.ts';
import {exactHosts,readCapped,MAX_OBJECT} from '../src/security.ts';
test('OPTIONS advertises only real pilot methods and makes no upstream fetch',async()=>{
 const r=await invoke(req('/','OPTIONS',{Authorization:auth}),env);assert.equal(r.status,204);assert.equal(r.headers.get('Allow'),'OPTIONS,GET,HEAD,PROPFIND');assert.equal(r.headers.get('DAV'),'1');
 const w=await invoke(req('/','OPTIONS',{Authorization:auth}),{...env,ASTRA_PILOT_WRITES:'YES'});assert.equal(w.headers.get('Allow'),'OPTIONS,GET,HEAD,PROPFIND,PUT');
});
test('real TeraboxClient rejects API redirect and invalid download path before redirect forwarding',async()=>{
 const prior=globalThis.fetch,calls=[];
 const n={api:exactHosts('www.terabox.com',true),upload:new Set(),cdn:exactHosts('cdn.example.test',false)};
 globalThis.fetch=async(u,i)=>{calls.push({u,i});return new Response(null,{status:302,headers:{location:'https://untrusted.example/'}});};
 try{
 const c=new TeraboxClient('synthetic-only','www.terabox.com',{network:n,minGapMs:0});
 await assert.rejects(()=>c.checkLogin());assert.equal(calls.length,1);assert.equal(calls[0].i.redirect,'manual');assert.ok(calls[0].i.headers.has('Cookie'));
 await assert.rejects(()=>c.fetchDownload('https://www.terabox.com/api/recycle/clear'));assert.equal(calls.length,1);
 await assert.rejects(()=>c.fetchDownload('https://evil.example/file/x'));assert.equal(calls.length,1);
 }finally{globalThis.fetch=prior;}
});
test('real download redirect strips Cookie and follows only exact configured CDN with synthetic bytes',async()=>{
 const prior=globalThis.fetch,calls=[];
 const n={api:exactHosts('www.terabox.com',true),upload:new Set(),cdn:exactHosts('cdn.example.test',false)};
 globalThis.fetch=async(u,i)=>{calls.push({u,i});return calls.length===1?new Response(null,{status:302,headers:{location:'https://cdn.example.test/file'}}):new Response('abc',{status:200,headers:{'Content-Length':'3','Content-Type':'application/octet-stream'}});};
 try{const c=new TeraboxClient('synthetic-only','www.terabox.com',{network:n,minGapMs:0});const r=await c.fetchDownload('https://www.terabox.com/file/x');assert.equal(await r.response.text(),'abc');assert.equal(calls.length,2);assert.equal(calls[0].i.headers.has('Cookie'),true);assert.equal(calls[1].i.headers.has('Cookie'),false);assert.equal(r.cookieless,true);}finally{globalThis.fetch=prior;}
});
test('stream bound detects byte overruns and exact payload',async()=>{assert.equal(await readCapped(new Response('abcdef').body,5),null);assert.equal((await readCapped(new Response('abc').body,3)).byteLength,3);});

import {createHash} from 'node:crypto';
import {TeraboxError} from '../src/terabox.ts';
test('worker create-only + independent mock restore; existing and race never overwrite',async()=>{
 const prot=TeraboxClient.prototype, methods=['quota','itemInfo','upload','pcsDownloadUrls','fetchDownload'];
 const originals=Object.fromEntries(methods.map(k=>[k,prot[k]]));
 const files=new Map(),sent=[]; let generation=1,raceStat=0;
 const cfg={...env,ASTRA_PILOT_WRITES:'YES',DAV_STATE:{idFromName:n=>n,get:id=>({fetch:async(url,init)=>{
   const path=new URL(url).pathname,body=JSON.parse(init.body);
   if(path==='/astra-budget')return Response.json({allowed:true});
   if(path==='/meta-gen')return Response.json(body.bump?++generation:generation);
   if(path==='/tokens')return Response.json({applies:[],recordTokens:[],applying:0});
   if(path==='/describe')return Response.json({});
   return Response.json(0);
 }})}};
 const item=(path,value)=>({path,server_filename:path.split('/').at(-1),isdir:0,size:value.length,mtime:12345,fs_id:'1',dlink:'https://www.terabox.com/file/'+encodeURIComponent(path)});
 prot.quota=async()=>({total:1e9,used:100,free:999999900});
 prot.itemInfo=async(path)=>{
   assert(path==='/pilot'||path.startsWith('/pilot/'));
   if(path==='/pilot')return {path,server_filename:'pilot',isdir:1,size:0,mtime:12345};
   if(path==='/pilot/race.7z'&&++raceStat>1)return item(path,new Uint8Array([1]));
   if(!files.has(path))throw new TeraboxError(-9,'not found');
   return item(path,files.get(path));
 };
 prot.upload=async(path,size,mtime,bytes,rtype)=>{assert.equal(rtype,0);assert(!files.has(path));sent.push({path,size,rtype});files.set(path,new Uint8Array(bytes));};
 prot.pcsDownloadUrls=(path)=>['https://www.terabox.com/file/'+encodeURIComponent(path)];
 prot.fetchDownload=async(url)=>{const value=files.get(decodeURIComponent(new URL(url).pathname.slice('/file/'.length)));return {response:new Response(value,{headers:{'Content-Length':String(value.length)}}),finalUrl:url,cookieless:false};};
 try{
 const put=()=>req('/archive.7z','PUT',{Authorization:auth,'If-None-Match':'*','Content-Length':'3'},'abc');
 assert.equal((await invoke(put(),cfg)).status,201);
 assert.equal((await invoke(put(),cfg)).status,412);
 const recovered=await invoke(req('/archive.7z','GET',{Authorization:auth}),cfg);assert.equal(recovered.status,200);
 const hash=createHash('sha256').update(Buffer.from(await recovered.arrayBuffer())).digest('hex');
 assert.equal(hash,createHash('sha256').update('abc').digest('hex'));
 assert.equal((await invoke(req('/race.7z','PUT',{Authorization:auth,'If-None-Match':'*','Content-Length':'3'},'xyz'),cfg)).status,412);
 assert.equal(sent.length,1);assert.equal(sent[0].path,'/pilot/archive.7z');
 }finally{for(const k of methods)prot[k]=originals[k];}
});

test('Access native context and exact audience are mandatory; spoofed headers are insufficient',async()=>{
 const r=req('/','OPTIONS',{Authorization:auth,'Cf-Access-Jwt-Assertion':'untrusted-header'});
 assert.equal((await worker.fetch(r,env,{})).status,403);
 assert.equal((await worker.fetch(r,env,{access:{aud:'other-aud'}})).status,403);
 assert.equal((await worker.fetch(r,{...env,ASTRA_ACCESS_AUD:undefined},{access:{aud:'synthetic-aud'}})).status,503);
 assert.equal((await invoke(r,env)).status,204);
});
test('real client does not retry or reroot on denial, rate limit or verification',async()=>{
 const prior=globalThis.fetch, policy={api:exactHosts('www.terabox.com,dm.terabox.com',true),upload:new Set(),cdn:new Set()};
 const cases=[()=>new Response('',{status:401}),()=>new Response('',{status:403}),()=>new Response('',{status:429,headers:{'Retry-After':'1'}}),()=>new Response('',{status:509}),()=>Response.json({errno:400141}),()=>Response.json({errno:-6},{headers:{'Url-Domain-Prefix':'dm'}})];
 for(const response of cases){let calls=0;globalThis.fetch=async()=>{calls++;return response();};const c=new TeraboxClient('synthetic-only','www.terabox.com',{network:policy,minGapMs:0});await assert.rejects(()=>c.checkLogin());assert.equal(calls,1);}
 globalThis.fetch=prior;
});
test('write requiring missing session jsToken stops before any network call or probe',async()=>{
 const prior=globalThis.fetch;let called=0;globalThis.fetch=async()=>{called++;throw Error('network must not run');};
 try {const c=new TeraboxClient('synthetic-only','www.terabox.com',{network:{api:exactHosts('www.terabox.com',true),upload:new Set(),cdn:new Set()},minGapMs:0});await assert.rejects(()=>c.upload('/pilot/fixture',3,Date.now(),new Uint8Array([1,2,3]),0));assert.equal(called,0);}
 finally {globalThis.fetch=prior;}
});
test('download authorization failure is one attempt with original provider URL; no host rewrite',async()=>{
 const prior=globalThis.fetch;let seen=[];
 try {const c=new TeraboxClient('synthetic-only','www.terabox.com',{network:{api:exactHosts('www.terabox.com,dm-d.terabox.com',true),upload:new Set(),cdn:new Set()},minGapMs:0});globalThis.fetch=async(u)=>{seen.push(u);return new Response('',{status:403});};await assert.rejects(()=>c.fetchDownload('https://dm-d.terabox.com/file/x'));assert.deepEqual(seen,['https://dm-d.terabox.com/file/x']);}
 finally{globalThis.fetch=prior;}
});
