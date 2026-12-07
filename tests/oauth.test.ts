import test,{mock} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {request as httpRequest} from 'node:http';
import {createServer as createTcpServer} from 'node:net';
import {createHash,randomBytes} from 'node:crypto';
import type {ServerConfig} from '../src/config.js';
import {parseAccounts} from '../src/accounts.js';
import {createHttpServer,type Runtime} from '../src/http.js';
import {parseClients,staticClients} from '../src/clients.js';
import {createOAuth,fetchMetadataDocument,hashPassword,loadOAuthConfig,publicAddress,publicLookup,redirectAllowed,DEFAULT_REDIRECT_URIS,type OAuthConfig} from '../src/oauth.js';
import {MAX_UNUSED_CLIENTS,openOAuthStore,registryId} from '../src/oauth-store.js';

const PASSWORD='correct horse battery staple';
const STATIC='static-key-0123456789abcdef-0123456789';
const ISSUER='https://sp-mcp.example.test';
const CLAUDE='https://claude.ai/api/mcp/auth_callback';
const CIMD='https://claude.ai/oauth/claude-code-client-metadata';
const sha=(key:string)=>createHash('sha256').update(key).digest('hex');
const pkce=()=>{const verifier=randomBytes(32).toString('base64url');return {verifier,challenge:createHash('sha256').update(verifier).digest('base64url')};};
let passwordHash='';
test.before(async()=>{passwordHash=await hashPassword(PASSWORD,1<<14);});

function settings(overrides:Partial<ServerConfig>={}):ServerConfig{
 return {listenHost:'127.0.0.1',port:1901,allowWrites:true,allowedHosts:['127.0.0.1','localhost','sp-mcp.example.test'],rateLimitMax:1000,rateLimitWindowMs:60_000,rateLimitAddressMax:1000,authFailureMax:1000,authBlockMs:900_000,allowedOrigins:[],timeZone:'Europe/Brussels',dayStartHour:4,changeLogPath:'data/changes/changes.jsonl',changeLogMaxBytes:1024*1024,...overrides};
}
type Live=Awaited<ReturnType<typeof listen>>;
async function listen(extra:{metadata?:Record<string,unknown>;now?:()=>number;overrides?:Partial<ServerConfig>;oauth?:boolean}={}){
 const root=mkdtempSync(join(tmpdir(),'sp-oauth-'));
 const passwordFile=join(root,'owner-password.scrypt');
 writeFileSync(passwordFile,passwordHash+'\n',{mode:0o600});
 const account=parseAccounts({accounts:[{id:'owner',credentialsPath:'unused.json',dataDir:'data'}]},root)[0];
 const state={tasks:{ids:['t1'],entities:{t1:{id:'t1',title:'Secret task title',notes:''}}}};
 const runtime=(()=>({sync:{current:async()=>({serverSeq:7,state}),invalidate(){}},writer:async()=>{throw new Error('WRITER_CALLED');}})) as unknown as ()=>Runtime;
 const clients=staticClients(parseClients({clients:[{id:'paperclip',keySha256:sha(STATIC)}]}));
 const config:OAuthConfig={issuer:ISSUER,resource:ISSUER+'/mcp',passwordFile,dbPath:':memory:',redirectUris:DEFAULT_REDIRECT_URIS};
 const store=openOAuthStore(':memory:',{now:extra.now});
 const fetched:string[]=[];
 const oauth=extra.oauth===false?null:createOAuth({config,store,allowedOrigins:[],now:extra.now,fetchMetadata:async url=>{fetched.push(url);if(!extra.metadata||!(url in extra.metadata))throw new Error('METADATA_STATUS');return extra.metadata[url];}});
 const server=createHttpServer({settings:settings(extra.overrides),clients,account,runtime,oauth,now:extra.now});
 await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',()=>resolve()));
 const address=server.address();
 if(!address||typeof address==='string')throw new Error('no port');
 return {port:address.port,store,fetched,close:()=>{server.close();store.close();rmSync(root,{recursive:true,force:true});}};
}
type Reply={status:number;headers:Record<string,string|string[]|undefined>;text:string;json:any};
function call(live:Live,method:string,path:string,options:{headers?:Record<string,string>;form?:Record<string,string>;json?:unknown}={}){
 return new Promise<Reply>((resolve,reject)=>{
  const payload=options.form?new URLSearchParams(options.form).toString():options.json!==undefined?JSON.stringify(options.json):'';
  const type=options.form?'application/x-www-form-urlencoded':'application/json';
  const request=httpRequest({hostname:'127.0.0.1',port:live.port,path,method,headers:{Host:'sp-mcp.example.test','Content-Type':type,Accept:'application/json, text/event-stream','Content-Length':Buffer.byteLength(payload),...options.headers}},res=>{
   const chunks:Buffer[]=[];res.on('data',(chunk:Buffer)=>chunks.push(chunk));res.on('end',()=>{
    const text=Buffer.concat(chunks).toString('utf8');let json:any;try{json=JSON.parse(text);}catch{json=undefined;}
    resolve({status:res.statusCode??0,headers:res.headers,text,json});
   });
  });
  request.on('error',reject);request.end(payload);
 });
}
const list={jsonrpc:'2.0',id:1,method:'tools/list',params:{}};
const tools=(live:Live,token:string)=>call(live,'POST','/mcp',{json:list,headers:{Authorization:'Bearer '+token}});
function authorizeUrl(params:Record<string,string>){return '/oauth/authorize?'+new URLSearchParams({response_type:'code',code_challenge_method:'S256',state:'st-1',...params}).toString();}
const requestId=(page:Reply)=>/name="request" value="([^"]+)"/.exec(page.text)?.[1]??'';
// Runs authorize, consent, and the code exchange for one client.
async function login(live:Live,clientId:string,redirectUri:string){
 const {verifier,challenge}=pkce();
 const page=await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:redirectUri,code_challenge:challenge,resource:ISSUER+'/mcp'}));
 assert.equal(page.status,200,page.text);
 const approved=await call(live,'POST','/oauth/authorize',{form:{request:requestId(page),password:PASSWORD,action:'approve'},headers:{Origin:ISSUER}});
 assert.equal(approved.status,303,approved.text);
 const location=new URL(String(approved.headers.location));
 assert.equal(location.origin+location.pathname,new URL(redirectUri).origin+new URL(redirectUri).pathname);
 assert.equal(location.searchParams.get('state'),'st-1');
 assert.equal(location.searchParams.get('iss'),ISSUER);
 const code=location.searchParams.get('code')!;
 const exchanged=await call(live,'POST','/oauth/token',{form:{grant_type:'authorization_code',code,redirect_uri:redirectUri,client_id:clientId,code_verifier:verifier,resource:ISSUER+'/mcp'}});
 assert.equal(exchanged.status,200,exchanged.text);
 return {code,verifier,tokens:exchanged.json as {access_token:string;refresh_token:string;expires_in:number;token_type:string;scope:string}};
}
async function register(live:Live,redirectUris:string[]){
 return call(live,'POST','/oauth/register',{json:{client_name:'Claude',redirect_uris:redirectUris,token_endpoint_auth_method:'client_secret_post'}});
}
function quiet(){
 const lines:string[]=[];
 const capture=(...args:unknown[])=>{lines.push(args.map(String).join(' '));};
 const spies=[mock.method(console,'info',capture),mock.method(console,'warn',capture),mock.method(console,'log',capture)];
 return {lines,restore:()=>spies.forEach(spy=>spy.mock.restore())};
}

test('PUBLIC_URL turns OAuth on and sets the issuer and resource',()=>{
 assert.equal(loadOAuthConfig({}),null);
 const config=loadOAuthConfig({PUBLIC_URL:'https://sp-mcp.nikchester.ru/'})!;
 assert.equal(config.issuer,'https://sp-mcp.nikchester.ru');
 assert.equal(config.resource,'https://sp-mcp.nikchester.ru/mcp');
 assert.equal(config.dbPath,'data/oauth.sqlite');
 assert.equal(loadOAuthConfig({PUBLIC_URL:'http://localhost:1901'})!.issuer,'http://localhost:1901');
 for(const bad of ['http://mcp.example.com','https://mcp.example.com/sub','https://mcp.example.com/?x=1','not a url'])assert.throws(()=>loadOAuthConfig({PUBLIC_URL:bad}),/PUBLIC_URL_INVALID/,bad);
 assert.deepEqual(loadOAuthConfig({PUBLIC_URL:'https://a.example',OAUTH_REDIRECT_URIS:'https://app.example/cb'})!.redirectUris,['https://app.example/cb']);
});

test('redirect allow list: exact, path prefix, and loopback with any port',()=>{
 const ok=['https://claude.ai/api/mcp/auth_callback','https://chatgpt.com/connector_platform_oauth_redirect','https://chatgpt.com/connector/oauth/abc123','http://localhost:33418/callback','http://127.0.0.1:8080/callback'];
 const bad=['https://claude.ai/api/mcp/auth_callback/x','https://claude.ai/api/mcp/auth_callback?x=1','https://evil.example/api/mcp/auth_callback','https://claude.ai.evil.example/api/mcp/auth_callback','http://claude.ai/api/mcp/auth_callback','https://chatgpt.com/connector/oauth/','https://chatgpt.com/connector/oauthx','http://localhost:1/other','https://localhost:1/callback','https://user@claude.ai/api/mcp/auth_callback','https://claude.ai/api/mcp/auth_callback#frag','javascript:alert(1)'];
 for(const uri of ok)assert.equal(redirectAllowed(uri,DEFAULT_REDIRECT_URIS),true,uri);
 for(const uri of bad)assert.equal(redirectAllowed(uri,DEFAULT_REDIRECT_URIS),false,uri);
});

test('metadata documents are fetched only from public addresses',()=>{
 for(const address of ['8.8.8.8','160.79.104.10','2606:4700::1111'])assert.equal(publicAddress(address),true,address);
 for(const address of ['127.0.0.1','10.1.2.3','172.16.0.1','192.168.1.1','169.254.169.254','100.64.0.1','0.0.0.0','::1','::','fd00::1','fe80::1','::ffff:127.0.0.1','::ffff:10.0.0.1','::ffff:7f00:1','::127.0.0.1','::a00:1','::8.8.8.8','fec0::1','feff::1','not-an-ip'])assert.equal(publicAddress(address),false,address);
});

test('the DNS lookup drops private answers and refuses when none is left',async()=>{
 const answers:Record<string,{address:string;family:number}[]>={
  mixed:[{address:'10.0.0.5',family:4},{address:'8.8.8.8',family:4},{address:'::1',family:6}],
  private:[{address:'127.0.0.1',family:4},{address:'::ffff:169.254.169.254',family:6},{address:'fec0::1',family:6}],
 };
 const lookup=publicLookup((host,_options,callback)=>host in answers?callback(null,answers[host]):callback(Object.assign(new Error('ENOTFOUND'),{code:'ENOTFOUND'}),[]));
 const run=(host:string,options:object)=>new Promise<unknown[]>(resolve=>lookup(host,options,(...args:unknown[])=>resolve(args)));
 assert.deepEqual(await run('mixed',{}),[null,'8.8.8.8',4]);
 assert.deepEqual(await run('mixed',{all:true}),[null,[{address:'8.8.8.8',family:4}]]);
 const [refused]=await run('private',{all:true}) as [NodeJS.ErrnoException];
 assert.equal(refused.message,'METADATA_ADDRESS_PRIVATE');assert.equal(refused.code,'EACCES');
 assert.equal((await run('missing',{}) as [Error])[0].message,'ENOTFOUND');
});

test('a metadata fetch has a deadline as well as an idle timeout',async()=>{
 // Accepts the connection and never answers, so the TLS handshake waits for a timer.
 const server=createTcpServer(()=>{});
 await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',()=>resolve()));
 const port=(server.address() as {port:number}).port;
 const toServer=(_host:string,options:any,callback:(...args:any[])=>void)=>options?.all?callback(null,[{address:'127.0.0.1',family:4}]):callback(null,'127.0.0.1',4);
 const started=Date.now();
 try{
  await assert.rejects(fetchMetadataDocument(`https://metadata.example.test:${port}/client`,{idleMs:60_000,deadlineMs:200,lookup:toServer}),/METADATA_TIMEOUT/);
  assert.ok(Date.now()-started<5000,'the deadline fired, not the idle timeout');
 }finally{server.close();}
});

test('discovery documents follow RFC 9728 and RFC 8414',async()=>{
 const live=await listen();
 try{
  const resource=await call(live,'GET','/.well-known/oauth-protected-resource');
  assert.equal(resource.status,200);
  assert.equal(resource.json.resource,ISSUER+'/mcp');
  assert.deepEqual(resource.json.authorization_servers,[ISSUER]);
  assert.deepEqual((await call(live,'GET','/.well-known/oauth-protected-resource/mcp')).json,resource.json);
  const server=await call(live,'GET','/.well-known/oauth-authorization-server');
  assert.equal(server.json.issuer,ISSUER);
  assert.equal(server.json.authorization_endpoint,ISSUER+'/oauth/authorize');
  assert.equal(server.json.token_endpoint,ISSUER+'/oauth/token');
  assert.equal(server.json.registration_endpoint,ISSUER+'/oauth/register');
  assert.deepEqual(server.json.code_challenge_methods_supported,['S256']);
  assert.deepEqual(server.json.token_endpoint_auth_methods_supported,['none']);
  assert.equal(server.json.client_id_metadata_document_supported,true);
  assert.equal(server.json.authorization_response_iss_parameter_supported,true);
  assert.equal((await call(live,'GET','/.well-known/oauth-other')).status,404);
  assert.equal((await call(live,'GET','/.well-known/oauth-authorization-server',{headers:{Host:'evil.example'}})).status,403);
 }finally{live.close();}
});

test('without PUBLIC_URL the OAuth routes are 404 and a 401 keeps the plain challenge',async()=>{
 const live=await listen({oauth:false});
 const log=quiet();
 try{
  assert.equal((await call(live,'GET','/.well-known/oauth-authorization-server')).status,404);
  assert.equal((await call(live,'POST','/oauth/register',{json:{redirect_uris:[CLAUDE]}})).status,404);
  assert.equal((await tools(live,'nope')).headers['www-authenticate'],'Bearer');
 }finally{log.restore();live.close();}
});

test('a 401 on /mcp points at the resource metadata; static keys still work',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const missing=await call(live,'POST','/mcp',{json:list});
  assert.equal(missing.status,401);
  assert.equal(missing.headers['www-authenticate'],`Bearer resource_metadata="${ISSUER}/.well-known/oauth-protected-resource"`);
  const wrong=await tools(live,'spa_not-a-token');
  assert.equal(wrong.status,401);
  assert.equal(wrong.headers['www-authenticate'],`Bearer error="invalid_token", resource_metadata="${ISSUER}/.well-known/oauth-protected-resource"`);
  const viaKey=await tools(live,STATIC);
  assert.equal(viaKey.status,200);assert.equal(viaKey.json.result.tools.length,15);
 }finally{log.restore();live.close();}
});

test('dynamic registration accepts only allow-listed redirect URIs and makes public clients',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const refused=await register(live,[CLAUDE,'https://evil.example/cb']);
  assert.equal(refused.status,400);assert.equal(refused.json.error,'invalid_redirect_uri');
  assert.equal((await register(live,[])).status,400);
  assert.equal((await call(live,'POST','/oauth/register',{json:{client_name:'x',redirect_uris:[CLAUDE],grant_types:['client_credentials']}})).status,400);
  const created=await register(live,[CLAUDE]);
  assert.equal(created.status,201,created.text);
  assert.equal(created.json.token_endpoint_auth_method,'none');
  assert.equal(created.json.client_secret,undefined);
  assert.deepEqual(created.json.redirect_uris,[CLAUDE]);
  const stored=live.store.getClient(created.json.client_id)!;
  assert.equal(stored.write,false);assert.equal(stored.id,registryId(created.json.client_id));
  assert.equal((await call(live,'POST','/oauth/register',{json:{redirect_uris:[CLAUDE]},headers:{Origin:'https://evil.example'}})).status,403);
 }finally{log.restore();live.close();}
});

test('authorization code flow with PKCE: read-only access, refresh rotation, and reuse revokes the family',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const clientId=(await register(live,[CLAUDE])).json.client_id;
  const {code,verifier,tokens}=await login(live,clientId,CLAUDE);
  assert.equal(tokens.token_type,'Bearer');assert.equal(tokens.expires_in,3600);
  assert.match(tokens.access_token,/^spa_/);assert.match(tokens.refresh_token,/^spr_/);
  const listed=await tools(live,tokens.access_token);
  assert.equal(listed.status,200);
  assert.equal(listed.json.result.tools.length,15,'OAuth clients are read-only by default, even with writes on');
  // The code works once; a replay also revokes what it issued.
  const replay=await call(live,'POST','/oauth/token',{form:{grant_type:'authorization_code',code,redirect_uri:CLAUDE,client_id:clientId,code_verifier:verifier}});
  assert.equal(replay.status,400);assert.equal(replay.json.error,'invalid_grant');
  assert.equal((await tools(live,tokens.access_token)).status,401);
  // A fresh login, then rotation.
  const second=(await login(live,clientId,CLAUDE)).tokens;
  const rotated=await call(live,'POST','/oauth/token',{form:{grant_type:'refresh_token',refresh_token:second.refresh_token,client_id:clientId}});
  assert.equal(rotated.status,200,rotated.text);
  assert.notEqual(rotated.json.refresh_token,second.refresh_token);
  assert.equal((await tools(live,rotated.json.access_token)).status,200);
  const wrongClient=await call(live,'POST','/oauth/token',{form:{grant_type:'refresh_token',refresh_token:rotated.json.refresh_token,client_id:'someone-else'}});
  assert.equal(wrongClient.json.error,'invalid_grant');
  const reused=await call(live,'POST','/oauth/token',{form:{grant_type:'refresh_token',refresh_token:second.refresh_token,client_id:clientId}});
  assert.equal(reused.json.error,'invalid_grant');
  assert.equal((await tools(live,rotated.json.access_token)).status,401,'reusing a rotated refresh token revokes the family');
  assert.equal((await call(live,'POST','/oauth/token',{form:{grant_type:'password',client_id:clientId}})).json.error,'unsupported_grant_type');
 }finally{log.restore();live.close();}
});

test('a wrong verifier, redirect URI, or resource gets no token',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const clientId=(await register(live,[CLAUDE])).json.client_id;
  for(const change of [{code_verifier:pkce().verifier},{redirect_uri:'https://chatgpt.com/connector_platform_oauth_redirect'},{resource:'https://other.example/mcp'}] as Record<string,string>[]){
   const {challenge,verifier}=pkce();
   const page=await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:challenge}));
   const approved=await call(live,'POST','/oauth/authorize',{form:{request:requestId(page),password:PASSWORD,action:'approve'}});
   const code=new URL(String(approved.headers.location)).searchParams.get('code')!;
   const reply=await call(live,'POST','/oauth/token',{form:{grant_type:'authorization_code',code,redirect_uri:CLAUDE,client_id:clientId,code_verifier:verifier,...change}});
   assert.equal(reply.status,400,JSON.stringify(change));
   assert.equal(reply.json.access_token,undefined);
  }
 }finally{log.restore();live.close();}
});

test('authorize refuses unknown redirect URIs on the page and requires S256',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const clientId=(await register(live,[CLAUDE])).json.client_id;
  const {challenge}=pkce();
  const elsewhere=await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:'https://chatgpt.com/connector_platform_oauth_redirect',code_challenge:challenge}));
  assert.equal(elsewhere.status,400);assert.equal(elsewhere.headers.location,undefined,'never redirects to an unregistered URI');
  const unknown=await call(live,'GET',authorizeUrl({client_id:'no-such-client',redirect_uri:CLAUDE,code_challenge:challenge}));
  assert.equal(unknown.status,400);assert.equal(unknown.headers.location,undefined);
  for(const params of [{code_challenge_method:'plain',code_challenge:challenge},{code_challenge:''},{response_type:'token',code_challenge:challenge}] as Record<string,string>[]){
   const reply=await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,...params}));
   assert.equal(reply.status,303,JSON.stringify(params));
   const location=new URL(String(reply.headers.location));
   assert.ok(location.searchParams.get('error'));assert.equal(location.searchParams.get('code'),null);
   assert.equal(location.searchParams.get('state'),'st-1');
  }
  const page=await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:challenge}));
  assert.match(String(page.headers['content-security-policy']),/frame-ancestors 'none'/);
  assert.equal(page.headers['x-frame-options'],'DENY');
  const denied=await call(live,'POST','/oauth/authorize',{form:{request:requestId(page),action:'deny'}});
  assert.equal(new URL(String(denied.headers.location)).searchParams.get('error'),'access_denied');
  const foreign=await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:challenge}));
  assert.equal((await call(live,'POST','/oauth/authorize',{form:{request:requestId(foreign),password:PASSWORD,action:'approve'},headers:{Origin:'https://evil.example'}})).status,403);
  assert.equal((await call(live,'POST','/oauth/authorize',{form:{request:'made-up',password:PASSWORD,action:'approve'}})).status,400);
 }finally{log.restore();live.close();}
});

test('client id metadata documents: valid documents sign in, others are refused',async()=>{
 const doc={client_id:CIMD,client_name:'Claude Code <b>',redirect_uris:['http://localhost/callback','http://127.0.0.1/callback'],token_endpoint_auth_method:'none'};
 const live=await listen({metadata:{[CIMD]:doc,'https://claude.ai/oauth/wrong-id':{...doc},'https://claude.ai/oauth/secret':{...doc,client_id:'https://claude.ai/oauth/secret',token_endpoint_auth_method:'client_secret_basic'}}});
 const log=quiet();
 try{
  const {challenge}=pkce();
  const page=await call(live,'GET',authorizeUrl({client_id:CIMD,redirect_uri:'http://localhost:49152/callback',code_challenge:challenge}));
  assert.equal(page.status,200,page.text);
  assert.equal(page.text.includes('Claude Code &lt;b&gt;'),true,'the client name is escaped');
  const {tokens}=await login(live,CIMD,'http://localhost:51000/callback');
  assert.equal((await tools(live,tokens.access_token)).status,200);
  const client=live.store.getClient(CIMD)!;
  assert.equal(client.kind,'cimd');assert.equal(client.write,false);assert.equal(client.id,registryId(CIMD));
  assert.equal(live.fetched.filter(url=>url===CIMD).length,1,'the document is cached');
  for(const clientId of ['https://claude.ai/oauth/wrong-id','https://claude.ai/oauth/secret','https://claude.ai/oauth/missing','https://127.0.0.1/doc','http://claude.ai/oauth/x']){
   const refused=await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:'http://localhost:1/callback',code_challenge:challenge}));
   assert.equal(refused.status,400,clientId);assert.equal(refused.headers.location,undefined);
  }
  assert.equal(live.fetched.includes('https://127.0.0.1/doc'),false,'IP literals are never fetched');
  // Revocation works like a disabled key.
  assert.equal(live.store.setClient(client.id,{enabled:false}),true);
  assert.equal((await tools(live,tokens.access_token)).status,401);
 }finally{log.restore();live.close();}
});

test('five wrong passwords lock sign-in for 15 minutes',async()=>{
 let time=1_000_000;
 const live=await listen({now:()=>time});
 const log=quiet();
 try{
  const clientId=(await register(live,[CLAUDE])).json.client_id;
  const {challenge}=pkce();
  const page=await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:challenge}));
  let id=requestId(page);
  for(let i=1;i<=4;i++){
   const wrong=await call(live,'POST','/oauth/authorize',{form:{request:id,password:'guess-'+i,action:'approve'}});
   assert.equal(wrong.status,401);assert.match(wrong.text,new RegExp(`${5-i} attempts left`));
   assert.equal(requestId(wrong),id,'the form is shown again');
  }
  const fifth=await call(live,'POST','/oauth/authorize',{form:{request:id,password:'guess-5',action:'approve'}});
  assert.equal(fifth.status,429);
  id=requestId(await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:challenge})));
  const locked=await call(live,'POST','/oauth/authorize',{form:{request:id,password:PASSWORD,action:'approve'}});
  assert.equal(locked.status,429,'even the right password is refused while locked');
  time+=14*60_000;
  id=requestId(await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:challenge})));
  assert.equal((await call(live,'POST','/oauth/authorize',{form:{request:id,password:PASSWORD,action:'approve'}})).status,429);
  time+=60_000;
  const open=await call(live,'POST','/oauth/authorize',{form:{request:id,password:PASSWORD,action:'approve'}});
  assert.equal(open.status,303);assert.ok(new URL(String(open.headers.location)).searchParams.get('code'));
  assert.equal(log.lines.some(line=>line.includes('"oauth_login_failed"')&&line.includes('"locked":true')),true);
 }finally{log.restore();live.close();}
});

test('parallel passwords are checked one at a time and only checked ones count',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const clientId=(await register(live,[CLAUDE])).json.client_id;
  const {challenge}=pkce();
  const id=requestId(await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:challenge})));
  const replies=await Promise.all([1,2,3,4].map(i=>call(live,'POST','/oauth/authorize',{form:{request:id,password:'guess-'+i,action:'approve'}})));
  const busy=replies.filter(reply=>reply.status===429);
  const checked=replies.filter(reply=>reply.status===401);
  assert.ok(busy.length>=1,'a guess sent while another is checked is refused');
  assert.equal(busy.length+checked.length,4);
  for(const reply of busy)assert.match(reply.text,/Another sign-in is being checked/);
  const after=await call(live,'POST','/oauth/authorize',{form:{request:id,password:'guess-5',action:'approve'}});
  assert.equal(after.status,401);
  assert.match(after.text,new RegExp(`${5-checked.length-1} attempts left`),'busy replies did not count');
 }finally{log.restore();live.close();}
});

test('the consent form accepts its own origin, a hidden one, or none, and nothing else',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const clientId=(await register(live,[CLAUDE])).json.client_id;
  for(const origin of [ISSUER,'null',undefined]){
   const {challenge}=pkce();
   const id=requestId(await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:challenge})));
   for(const foreign of ['https://evil.example',ISSUER+'.evil.example','http://sp-mcp.example.test']){
    const refused=await call(live,'POST','/oauth/authorize',{form:{request:id,password:PASSWORD,action:'approve'},headers:{Origin:foreign}});
    assert.equal(refused.status,403,foreign);assert.equal(refused.headers.location,undefined);
   }
   const approved=await call(live,'POST','/oauth/authorize',{form:{request:id,password:PASSWORD,action:'approve'},headers:origin?{Origin:origin}:{}});
   assert.equal(approved.status,303,String(origin));
   assert.ok(new URL(String(approved.headers.location)).searchParams.get('code'),'a refused post left the request usable');
  }
  assert.equal(log.lines.some(line=>line.includes('"oauth_login_failed"')),false,'a refused post is not a password attempt');
 }finally{log.restore();live.close();}
});

test('the consent page cannot be framed, cached, or sniffed and posts only home or to the app',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const clientId=(await register(live,[CLAUDE])).json.client_id;
  const page=await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:pkce().challenge}));
  assert.equal(page.status,200);
  assert.equal(page.headers['content-security-policy'],"default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://claude.ai; frame-ancestors 'none'; base-uri 'none'");
  assert.equal(page.headers['x-frame-options'],'DENY');
  assert.equal(page.headers['x-content-type-options'],'nosniff');
  assert.equal(page.headers['referrer-policy'],'no-referrer');
  assert.equal(page.headers['cache-control'],'no-store');
  assert.equal(page.headers['content-type'],'text/html; charset=utf-8');
  assert.match(page.text,/<form method="post" action="\/oauth\/authorize">/);
  assert.match(page.text,/read-only access/);
 }finally{log.restore();live.close();}
});

test('a full registration table pushes out the oldest unused client, keeping one with a code',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const first=live.store.registerClient('first',[CLAUDE]);
  const second=live.store.registerClient('second',[CLAUDE]);
  for(let i=2;i<MAX_UNUSED_CLIENTS;i++)live.store.registerClient('filler',[CLAUDE]);
  live.store.createCode({clientId:first.clientId,redirectUri:CLAUDE,challenge:pkce().challenge,scope:'mcp'});
  const created=await register(live,[CLAUDE]);
  assert.equal(created.status,201,created.text);
  assert.ok(live.store.getClient(first.clientId),'a client in the middle of a sign-in stays');
  assert.equal(live.store.getClient(second.clientId),null,'the oldest without a code goes');
  assert.equal(live.store.listClients().length,MAX_UNUSED_CLIENTS);
  // A client that got a token is no longer unused and is never pushed out.
  const {tokens}=await login(live,created.json.client_id,CLAUDE);
  for(let i=0;i<MAX_UNUSED_CLIENTS;i++)assert.equal((await register(live,[CLAUDE])).status,201);
  assert.equal((await tools(live,tokens.access_token)).status,200);
 }finally{log.restore();live.close();}
});

test('a registration pushed out while the form is open gets no code and no metadata row',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const clientId=(await register(live,[CLAUDE])).json.client_id;
  const id=requestId(await call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:pkce().challenge})));
  assert.equal(live.store.removeClient(registryId(clientId)),true);
  const approved=await call(live,'POST','/oauth/authorize',{form:{request:id,password:PASSWORD,action:'approve'}});
  assert.equal(approved.status,303);
  const location=new URL(String(approved.headers.location));
  assert.equal(location.searchParams.get('error'),'access_denied');assert.equal(location.searchParams.get('code'),null);
  assert.equal(live.store.getClient(clientId),null);
  assert.equal(log.lines.some(line=>line.includes('"client_missing"')),true);
 }finally{log.restore();live.close();}
});

test('a flood of authorize requests does not drop the form the owner is typing in',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const clientId=(await register(live,[CLAUDE])).json.client_id;
  const open=()=>call(live,'GET',authorizeUrl({client_id:clientId,redirect_uri:CLAUDE,code_challenge:pkce().challenge})).then(requestId);
  const owner=await open();
  assert.equal((await call(live,'POST','/oauth/authorize',{form:{request:owner,password:'typo',action:'approve'}})).status,401);
  const untouched=await open();
  for(let i=0;i<100;i++)await open();
  assert.equal((await call(live,'POST','/oauth/authorize',{form:{request:untouched,password:PASSWORD,action:'approve'}})).status,400,'an untouched request is pushed out first');
  const approved=await call(live,'POST','/oauth/authorize',{form:{request:owner,password:PASSWORD,action:'approve'}});
  assert.equal(approved.status,303);assert.ok(new URL(String(approved.headers.location)).searchParams.get('code'));
 }finally{log.restore();live.close();}
});

test('the log has client ids but no password, code, or token',async()=>{
 const live=await listen();
 const log=quiet();
 try{
  const clientId=(await register(live,[CLAUDE])).json.client_id;
  const {code,verifier,tokens}=await login(live,clientId,CLAUDE);
  await tools(live,tokens.access_token);
  await call(live,'POST','/oauth/token',{form:{grant_type:'refresh_token',refresh_token:'spr_wrong-refresh-token',client_id:clientId}});
  await new Promise(resolve=>setTimeout(resolve,20));
  const all=log.lines.join('\n');
  assert.equal(all.includes(registryId(clientId)),true);
  assert.equal(all.includes('"mcp_request"'),true);
  for(const secret of [PASSWORD,code,verifier,tokens.access_token,tokens.refresh_token,'spr_wrong-refresh-token',clientId,sha(tokens.access_token),passwordHash])assert.equal(all.includes(secret),false,secret);
 }finally{log.restore();live.close();}
});
