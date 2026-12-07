import test,{mock} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,chmodSync,rmSync,renameSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {request as httpRequest} from 'node:http';
import {createHash} from 'node:crypto';
import type {ServerConfig} from '../src/config.js';
import {parseAccounts} from '../src/accounts.js';
import {createHttpServer,type Runtime} from '../src/http.js';
import {createClientRegistry,matchClient,parseClients,staticClients,type ClientSource} from '../src/clients.js';
import {createRateLimiter} from '../src/rate-limit.js';

const READER='reader-key-0123456789abcdef-0123456789';
const WRITER='writer-key-0123456789abcdef-0123456789';
const LEGACY='legacy-key-0123456789abcdef-0123456789';
const PROXY='proxy-token-0123456789abcdef-012345678';
const sha=(key:string)=>createHash('sha256').update(key).digest('hex');
const posix=process.platform!=='win32';

test('clients file is validated and stores only key hashes',()=>{
 const clients=parseClients({clients:[{id:'paperclip',keySha256:sha(READER)},{id:'writer',keySha256:sha(WRITER).toUpperCase(),write:true,enabled:true}]});
 assert.deepEqual(clients.map(c=>[c.id,c.write,c.enabled]),[['paperclip',false,true],['writer',true,true]]);
 assert.throws(()=>parseClients({clients:[{id:'a',keySha256:sha(READER)},{id:'a',keySha256:sha(WRITER)}]}),/CLIENTS_CONFIG_INVALID/);
 assert.throws(()=>parseClients({clients:[{id:'a',keySha256:sha(READER)},{id:'b',keySha256:sha(READER)}]}),/CLIENTS_CONFIG_INVALID/);
 assert.throws(()=>parseClients({clients:[{id:'a',keySha256:'abc'}]}),/CLIENTS_CONFIG_INVALID/);
 assert.throws(()=>parseClients({clients:[{id:'a',key:READER,keySha256:sha(READER)}]}),/CLIENTS_CONFIG_INVALID/);
 assert.throws(()=>parseClients({clients:[{id:'bad id',keySha256:sha(READER)}]}),/CLIENTS_CONFIG_INVALID/);
});

test('a key matches its client, a disabled client is refused, and other keys miss',()=>{
 const clients=parseClients({clients:[{id:'paperclip',keySha256:sha(READER)},{id:'old',keySha256:sha(WRITER),enabled:false}]});
 const hit=matchClient(clients,READER);
 assert.equal(hit.ok&&hit.client.id,'paperclip');
 assert.deepEqual(matchClient(clients,WRITER),{ok:false,reason:'disabled'});
 assert.deepEqual(matchClient(clients,READER+'x'),{ok:false,reason:'mismatch'});
 assert.deepEqual(matchClient(clients,''),{ok:false,reason:'mismatch'});
});

test('rate limiter blocks after max and can start a longer block',()=>{
 let time=0;
 const plain=createRateLimiter(2,1000,{now:()=>time});
 assert.equal(plain.take('a').ok,true);assert.equal(plain.take('a').ok,true);
 assert.equal(plain.take('a').ok,false);assert.equal(plain.take('b').ok,true);
 time=1000;assert.equal(plain.take('a').ok,true);
 const guard=createRateLimiter(2,1000,{blockMs:10_000,now:()=>time});
 assert.equal(guard.hit('x'),false);assert.equal(guard.hit('x'),true);
 assert.equal(guard.blocked('x'),10);
 time+=9_999;assert.equal(guard.blocked('x'),1);
 time+=1;assert.equal(guard.blocked('x'),0);
});

test('registry reloads the clients file without a restart and falls back to access.key',{skip:!posix},()=>{
 const dir=mkdtempSync(join(tmpdir(),'sp-clients-')),path=join(dir,'clients.json');
 let time=0;
 const write=(value:unknown,mode=0o600)=>{const tmp=path+'.tmp';writeFileSync(tmp,typeof value==='string'?value:JSON.stringify(value),{mode});chmodSync(tmp,mode);renameSync(tmp,path);};
 const info=mock.method(console,'info',()=>{}),warn=mock.method(console,'warn',()=>{});
 try{
  const registry=createClientRegistry({path,legacyKey:()=>LEGACY,checkIntervalMs:5000,now:()=>time});
  assert.deepEqual(registry.clients(),[{id:'default',write:true,enabled:true}]);
  assert.equal(registry.match(LEGACY).ok,true);
  write({clients:[{id:'paperclip',keySha256:sha(READER)}]});
  time=4999;assert.equal(registry.match(READER).ok,false,'not checked before the interval');
  time=5000;assert.equal(registry.match(READER).ok,true);
  assert.equal(registry.match(LEGACY).ok,false,'legacy key is ignored while the file exists');
  write({clients:[{id:'paperclip',keySha256:sha(READER),enabled:false}]});
  time=10_000;assert.deepEqual(registry.match(READER),{ok:false,reason:'disabled'});
  write('{broken');
  time=15_000;assert.equal(registry.match(READER).ok,false);
  assert.equal(JSON.stringify(warn.mock.calls.map(c=>c.arguments)).includes('CLIENTS_CONFIG_INVALID'),true);
  write({clients:[{id:'paperclip',keySha256:sha(READER)}]},0o644);
  time=20_000;assert.equal(registry.match(READER).ok,false,'a readable file is refused');
  chmodSync(path,0o600);
  time=25_000;assert.equal(registry.match(READER).ok,true,'a lone chmod is noticed');
  chmodSync(path,0o640);
  time=30_000;assert.equal(registry.match(READER).ok,false,'a lone chmod to group-readable is noticed');
  rmSync(path);
  time=35_000;assert.equal(registry.match(LEGACY).ok,true);
  write({clients:[{id:'paperclip',keySha256:sha(READER)}]},0o644);
  assert.throws(()=>createClientRegistry({path,legacyKey:()=>LEGACY}),/CLIENTS_FILE_PERMISSIONS/);
  assert.throws(()=>createClientRegistry({path:join(dir,'missing.json'),legacyKey:()=>{throw new Error('ACCESS_KEY_NOT_CONFIGURED');}}),/ACCESS_KEY_NOT_CONFIGURED/);
 }finally{info.mock.restore();warn.mock.restore();rmSync(dir,{recursive:true,force:true});}
});

function settings(overrides:Partial<ServerConfig>={}):ServerConfig{
 return {listenHost:'127.0.0.1',port:1901,allowWrites:true,allowedHosts:['127.0.0.1','localhost'],rateLimitMax:120,rateLimitWindowMs:60_000,rateLimitAddressMax:60,authFailureMax:10,authBlockMs:900_000,allowedOrigins:[],timeZone:'Europe/Brussels',dayStartHour:4,changeLogPath:'data/changes/changes.jsonl',changeLogMaxBytes:1024*1024,...overrides};
}
const TITLE='Secret task title about payroll';
const TASK_ID='task-id-should-not-be-logged';
async function listen(overrides:Partial<ServerConfig>={},extra:{clients?:ClientSource;proxyToken?:string;now?:()=>number}={}){
 const root=mkdtempSync(join(tmpdir(),'sp-http-'));
 const account=parseAccounts({accounts:[{id:'owner',credentialsPath:'unused.json',dataDir:'data'}]},root)[0];
 const state={tasks:{ids:[TASK_ID],entities:{[TASK_ID]:{id:TASK_ID,title:TITLE,notes:'private notes'}}}};
 const runtime=(()=>({sync:{current:async()=>({serverSeq:7,state}),invalidate(){}},writer:async()=>{throw new Error('WRITER_CALLED');}})) as unknown as ()=>Runtime;
 const clients=extra.clients??staticClients(parseClients({clients:[{id:'paperclip',keySha256:sha(READER)},{id:'writer',keySha256:sha(WRITER),write:true}]}));
 const server=createHttpServer({settings:settings(overrides),clients,account,runtime,proxyToken:extra.proxyToken,now:extra.now});
 await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',()=>resolve()));
 const address=server.address();
 if(!address||typeof address==='string')throw new Error('no port');
 return {port:address.port,close:()=>{server.close();rmSync(root,{recursive:true,force:true});}};
}
function post(port:number,body:unknown,headers:Record<string,string>={}){
 return new Promise<{status:number;json:any}>((resolve,reject)=>{
  const payload=JSON.stringify(body);
  const request=httpRequest({
   hostname:'127.0.0.1',port,path:'/mcp',method:'POST',
   headers:{'Content-Type':'application/json',Accept:'application/json, text/event-stream',Host:`127.0.0.1:${port}`,'Content-Length':Buffer.byteLength(payload),...headers},
  },res=>{
   const chunks:Buffer[]=[];res.on('data',(chunk:Buffer)=>chunks.push(chunk));res.on('end',()=>{
    const text=Buffer.concat(chunks).toString('utf8');let json:any;try{json=JSON.parse(text);}catch{json=text;}
    resolve({status:res.statusCode??0,json});
   });
  });
  request.on('error',reject);request.end(payload);
 });
}
const list={jsonrpc:'2.0',id:2,method:'tools/list',params:{}};
const bearer=(key:string)=>({Authorization:'Bearer '+key});
const toolNames=async(port:number,key:string)=>(await post(port,list,bearer(key))).json.result.tools.map((tool:{name:string})=>tool.name);

test('write tools need both the global switch and write:true on the client',async()=>{
 const on=await listen({allowWrites:true});
 try{
  assert.equal((await toolNames(on.port,READER)).length,15);
  const writer=await toolNames(on.port,WRITER);
  assert.equal(writer.length,45);assert.equal(writer.includes('create_task'),true);
 }finally{on.close();}
 const off=await listen({allowWrites:false});
 try{assert.equal((await toolNames(off.port,WRITER)).length,15);}finally{off.close();}
});

test('a foreign Origin is refused; listed origins and requests without Origin pass',async()=>{
 const live=await listen({allowedOrigins:['https://claude.ai']});
 try{
  assert.equal((await post(live.port,list,bearer(READER))).status,200);
  assert.equal((await post(live.port,list,{...bearer(READER),Origin:'https://claude.ai'})).status,200);
  const foreign=await post(live.port,list,{...bearer(READER),Origin:'https://evil.example'});
  assert.equal(foreign.status,403);assert.equal(foreign.json.error,'forbidden_origin');
  assert.equal((await post(live.port,list,{...bearer(READER),Origin:'null'})).status,403);
 }finally{live.close();}
});

test('authenticated requests are limited per client, not per address',async()=>{
 const live=await listen({rateLimitMax:2,rateLimitAddressMax:1});
 try{
  assert.equal((await post(live.port,list,bearer(READER))).status,200);
  assert.equal((await post(live.port,list,bearer(READER))).status,200);
  const limited=await post(live.port,list,bearer(READER));
  assert.equal(limited.status,429);assert.equal(limited.json.error,'rate_limited');
  assert.equal((await post(live.port,list,bearer(WRITER))).status,200);
 }finally{live.close();}
});

test('repeated wrong keys block the address for authBlockMs',async()=>{
 let time=1_000_000;
 const live=await listen({authFailureMax:3,authBlockMs:900_000},{now:()=>time});
 const warn=mock.method(console,'warn',()=>{});
 try{
  for(let i=0;i<3;i++)assert.equal((await post(live.port,list,bearer('wrong-key-'+i))).status,401);
  const blocked=await post(live.port,list,bearer(READER));
  assert.equal(blocked.status,429);
  time+=60_000;assert.equal((await post(live.port,list,bearer(READER))).status,429,'the block outlasts the window');
  time+=840_000;assert.equal((await post(live.port,list,bearer(READER))).status,200);
  assert.equal(warn.mock.calls.some(c=>String(c.arguments[0]).includes('"auth_blocked"')),true);
 }finally{warn.mock.restore();live.close();}
});

test('X-Forwarded-For is trusted only with the proxy token',async()=>{
 const live=await listen({authFailureMax:2},{proxyToken:PROXY});
 const warn=mock.method(console,'warn',()=>{});
 try{
  const via=(ip:string,token=PROXY)=>({'X-Forwarded-For':ip,'X-SuperSync-Proxy':token});
  for(let i=0;i<2;i++)assert.equal((await post(live.port,list,{...bearer('wrong'),...via('203.0.113.7')})).status,401);
  assert.equal((await post(live.port,list,{...bearer(READER),...via('203.0.113.7')})).status,429);
  assert.equal((await post(live.port,list,{...bearer(READER),...via('198.51.100.9')})).status,200);
  // Without the token the header is ignored and the socket address is used.
  for(let i=0;i<2;i++)assert.equal((await post(live.port,list,{...bearer('wrong'),...via('192.0.2.1','not-the-proxy-token-0123456789abcdef')})).status,401);
  assert.equal((await post(live.port,list,{...bearer(READER),...via('192.0.2.2','not-the-proxy-token-0123456789abcdef')})).status,429);
  assert.equal((await post(live.port,list,{...bearer(READER),...via('198.51.100.9')})).status,200);
 }finally{warn.mock.restore();live.close();}
});

test('the request log names the client and tool without keys, arguments, or task content',async()=>{
 const live=await listen();
 const lines:string[]=[];
 const capture=(...args:unknown[])=>{lines.push(args.map(String).join(' '));};
 const info=mock.method(console,'info',capture),warn=mock.method(console,'warn',capture),log=mock.method(console,'log',capture);
 try{
  const called=await post(live.port,{jsonrpc:'2.0',id:3,method:'tools/call',params:{name:'get_task',arguments:{id:TASK_ID}}},bearer(READER));
  assert.equal(called.status,200);
  assert.equal(JSON.stringify(called.json).includes(TITLE),true,'the client still gets the task');
  assert.equal((await post(live.port,list,bearer('wrong-key-that-must-not-be-logged'))).status,401);
  await new Promise(resolve=>setTimeout(resolve,20));
  const entry=lines.map(line=>{try{return JSON.parse(line);}catch{return {};}}).find(item=>item.event==='mcp_request'&&item.tool==='get_task');
  assert.ok(entry,lines.join('\n'));
  assert.equal(entry.clientId,'paperclip');assert.equal(entry.status,200);assert.equal(typeof entry.ms,'number');
  assert.equal(lines.some(line=>line.includes('"auth_rejected"')),true);
  const all=lines.join('\n');
  for(const secret of [READER,WRITER,'wrong-key-that-must-not-be-logged',TITLE,'private notes',TASK_ID,sha(READER)])assert.equal(all.includes(secret),false,secret);
 }finally{info.mock.restore();warn.mock.restore();log.mock.restore();live.close();}
});
