import {randomBytes,scrypt,timingSafeEqual} from 'node:crypto';
import {lookup} from 'node:dns';
import {readFileSync,statSync} from 'node:fs';
import {request as httpsRequest} from 'node:https';
import {BlockList,isIP} from 'node:net';
import type {IncomingMessage,ServerResponse} from 'node:http';
import {createRateLimiter} from './rate-limit.js';
import type {OAuthStore} from './oauth-store.js';
// The bridge is its own authorization server for one owner. Anyone may
// register a client, but a code is issued only after the owner types the
// password, and only to a redirect URI on the allow list.
export const DEFAULT_REDIRECT_URIS=[
 'https://claude.ai/api/mcp/auth_callback',
 'https://chatgpt.com/connector_platform_oauth_redirect',
 'https://chatgpt.com/connector/oauth/*',
 'http://localhost:*/callback',
 'http://127.0.0.1:*/callback',
];
export const PASSWORD_MAX_FAILURES=5;
export const PASSWORD_BLOCK_MS=15*60_000;
const SCOPE='mcp';
const PENDING_TTL_MS=10*60_000;
const MAX_PENDING=100;
const BODY_MAX=16*1024;
const METADATA_MAX=16*1024;
const METADATA_TTL_MS=10*60_000;
export type OAuthConfig={issuer:string;resource:string;passwordFile:string;dbPath:string;redirectUris:string[]};
// OAuth is on only when PUBLIC_URL is set. It is the origin clients use, so
// the issuer and the resource follow it instead of a fixed domain.
export function loadOAuthConfig(env:NodeJS.ProcessEnv=process.env):OAuthConfig|null{
 const raw=(env.PUBLIC_URL??'').trim();
 if(!raw)return null;
 let url:URL;
 try{url=new URL(raw);}catch{throw new Error('PUBLIC_URL_INVALID');}
 const loopback=['localhost','127.0.0.1','[::1]'].includes(url.hostname);
 if(!(url.protocol==='https:'||(url.protocol==='http:'&&loopback))||url.username||url.password||url.search||url.hash||(url.pathname!=='/'&&url.pathname!==''))throw new Error('PUBLIC_URL_INVALID');
 const list=(env.OAUTH_REDIRECT_URIS??'').split(',').map(item=>item.trim()).filter(Boolean);
 for(const pattern of list)if(!validPattern(pattern))throw new Error('OAUTH_REDIRECT_URIS_INVALID');
 return {
  issuer:url.origin,resource:url.origin+'/mcp',
  passwordFile:env.OWNER_PASSWORD_FILE||'secrets/owner-password.scrypt',
  dbPath:env.OAUTH_DB_PATH||'data/oauth.sqlite',
  redirectUris:list.length?list:DEFAULT_REDIRECT_URIS,
 };
}
// Patterns: an exact URL, `scheme://host:*/path` for any port (loopback
// clients pick one at run time, RFC 8252 §7.3), or a trailing `/*` for a path prefix.
function validPattern(pattern:string){
 try{const url=new URL(pattern.replace(':*/',':1/'));return (url.protocol==='https:'||url.protocol==='http:')&&!url.username&&!url.password&&!url.hash&&!url.search;}catch{return false;}
}
function parseRedirect(value:string){
 try{const url=new URL(value);return url.protocol==='https:'||url.protocol==='http:'?url:null;}catch{return null;}
}
export function redirectAllowed(value:string,patterns:readonly string[]){
 const url=parseRedirect(value);
 if(!url||url.username||url.password||url.hash||value.includes('#'))return false;
 return patterns.some(pattern=>{
  const anyPort=pattern.includes(':*/');
  const base=new URL(pattern.replace(':*/',':1/'));
  if(url.protocol!==base.protocol||url.hostname!==base.hostname)return false;
  if(!anyPort&&url.port!==base.port)return false;
  if(base.pathname.endsWith('/*'))return url.pathname.startsWith(base.pathname.slice(0,-1))&&url.pathname.length>base.pathname.length-1;
  return url.pathname===base.pathname&&!url.search;
 });
}
// A registered loopback URI matches the same URI with any port.
function sameRedirect(registered:string,presented:string){
 if(registered===presented)return true;
 const a=parseRedirect(registered),b=parseRedirect(presented);
 if(!a||!b||a.protocol!=='http:'||!['localhost','127.0.0.1','[::1]'].includes(a.hostname))return false;
 return a.hostname===b.hostname&&a.pathname===b.pathname&&a.search===b.search&&b.protocol==='http:';
}
// Password hash: scrypt$N$r$p$salt$hash, salt and hash in base64url.
export function hashPassword(password:string,cost=1<<15):Promise<string>{
 const salt=randomBytes(16);
 return new Promise((resolve,reject)=>scrypt(password,salt,32,{N:cost,r:8,p:1,maxmem:256*cost*8},(error,key)=>error?reject(error):resolve(`scrypt$${cost}$8$1$${salt.toString('base64url')}$${key.toString('base64url')}`)));
}
function parseHash(text:string){
 const match=/^scrypt\$(\d+)\$(\d+)\$(\d+)\$([A-Za-z0-9_-]{16,})\$([A-Za-z0-9_-]{32,})$/.exec(text.trim());
 if(!match)return null;
 const [N,r,p]=[Number(match[1]),Number(match[2]),Number(match[3])];
 if(N<1<<14||N>1<<20||(N&(N-1))!==0||r<1||r>32||p<1||p>4)return null;
 return {N,r,p,salt:Buffer.from(match[4],'base64url'),hash:Buffer.from(match[5],'base64url')};
}
// Read on every attempt, so a new password takes effect without a restart.
export function readPasswordHash(path:string){
 if((statSync(path).mode & 0o077)!==0)throw new Error('OWNER_PASSWORD_FILE_PERMISSIONS');
 const parsed=parseHash(readFileSync(path,'utf8'));
 if(!parsed)throw new Error('OWNER_PASSWORD_INVALID');
 return parsed;
}
function verifyPassword(password:string,stored:NonNullable<ReturnType<typeof parseHash>>){
 return new Promise<boolean>(resolve=>scrypt(password,stored.salt,stored.hash.length,{N:stored.N,r:stored.r,p:stored.p,maxmem:256*stored.N*stored.r*stored.p},(error,key)=>resolve(!error&&timingSafeEqual(key,stored.hash))));
}
// Metadata documents are fetched from the internet. Only public addresses are
// dialled; the check runs inside the socket's DNS lookup, so a second
// resolution cannot swap in a private address.
const privateRanges=new BlockList();
for(const [net,bits] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.168.0.0',16],['198.18.0.0',15],['224.0.0.0',3]] as const)privateRanges.addSubnet(net,bits,'ipv4');
// ::/96 covers ::, ::1, and IPv4-compatible ::a.b.c.d; fec0::/10 is the old
// site-local range. For IPv4-mapped ::ffff:a.b.c.d (in either notation) the
// BlockList applies the IPv4 ranges itself.
for(const [net,bits] of [['::',96],['fc00::',7],['fe80::',10],['fec0::',10],['ff00::',8],['64:ff9b::',96],['2001:db8::',32]] as const)privateRanges.addSubnet(net,bits,'ipv6');
export function publicAddress(address:string){
 const family=isIP(address);
 if(!family)return false;
 return !privateRanges.check(address,family===6?'ipv6':'ipv4');
}
type Resolver=(host:string,options:{all:true},callback:(error:NodeJS.ErrnoException|null,addresses:{address:string;family:number}[])=>void)=>void;
// A socket lookup that drops private addresses from what DNS returned.
export function publicLookup(resolve:Resolver=lookup as Resolver){
 return (host:string,options:any,callback:(...args:any[])=>void)=>resolve(host,{all:true},(error,addresses)=>{
  if(error)return callback(error);
  const usable=addresses.filter(item=>publicAddress(item.address));
  if(!usable.length)return callback(Object.assign(new Error('METADATA_ADDRESS_PRIVATE'),{code:'EACCES'}));
  if(options?.all)return callback(null,usable);
  callback(null,usable[0].address,usable[0].family);
 });
}
// idleMs is the longest silence, deadlineMs the whole fetch, so a server that
// trickles a byte at a time cannot hold the authorize request open.
export function fetchMetadataDocument(url:string,options:{idleMs?:number;deadlineMs?:number;lookup?:ReturnType<typeof publicLookup>}={}):Promise<unknown>{
 return new Promise((resolve,reject)=>{
  const request=httpsRequest(url,{method:'GET',lookup:(options.lookup??publicLookup()) as any,headers:{Accept:'application/json'},timeout:options.idleMs??5000},res=>{
   if(res.statusCode!==200){res.resume();return reject(new Error('METADATA_STATUS'));}
   const chunks:Buffer[]=[];let size=0;
   res.on('data',(chunk:Buffer)=>{size+=chunk.length;if(size>METADATA_MAX){request.destroy();reject(new Error('METADATA_TOO_LARGE'));}else chunks.push(chunk);});
   res.on('end',()=>{try{resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));}catch{reject(new Error('METADATA_INVALID'));}});
  });
  const deadline=setTimeout(()=>request.destroy(new Error('METADATA_TIMEOUT')),options.deadlineMs??10_000);
  request.on('close',()=>clearTimeout(deadline));
  request.on('timeout',()=>request.destroy(new Error('METADATA_TIMEOUT')));
  request.on('error',reject);
  request.end();
 });
}
// A client id that is an https URL with a path names its own metadata document
// (draft-ietf-oauth-client-id-metadata-document).
function isMetadataUrl(value:string){
 try{const url=new URL(value);return url.protocol==='https:'&&url.pathname.length>1&&!url.username&&!url.password&&!url.hash&&!isIP(url.hostname.replace(/^\[|\]$/g,''))&&value.length<=512;}catch{return false;}
}
const escapeHtml=(value:string)=>value.replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]!));
const clean=(value:unknown,max:number)=>typeof value==='string'?value.replace(/[\u0000-\u001f\u007f]/g,'').slice(0,max):'';
type Pending={clientId:string;kind:'dcr'|'cimd';clientName:string;redirectUris:string[];redirectUri:string;state:string|undefined;challenge:string;scope:string;expires:number;tried:boolean};
type ClientInfo={clientId:string;name:string;redirectUris:string[];kind:'dcr'|'cimd'};
export type OAuthOptions={
 config:OAuthConfig;
 store:OAuthStore;
 allowedOrigins:readonly string[];
 fetchMetadata?:(url:string)=>Promise<unknown>;
 now?:()=>number;
};
export function createOAuth(options:OAuthOptions){
 const {config,store}=options;
 const now=options.now??Date.now;
 const fetchMetadata=options.fetchMetadata??fetchMetadataDocument;
 const pending=new Map<string,Pending>();
 const metadataCache=new Map<string,{expires:number;client:ClientInfo|null}>();
 // One owner, so wrong passwords are counted together, wherever they come from.
 let checking=false;
 const password=createRateLimiter(PASSWORD_MAX_FAILURES,PASSWORD_BLOCK_MS,{blockMs:PASSWORD_BLOCK_MS,now});
 const resourceMetadataUrl=config.issuer+'/.well-known/oauth-protected-resource';
 const log=(event:string,fields:Record<string,unknown>={})=>console.info(JSON.stringify({event,...fields}));
 const protectedResource={resource:config.resource,authorization_servers:[config.issuer],bearer_methods_supported:['header'],scopes_supported:[SCOPE],resource_name:'SuperSync MCP'};
 const authorizationServer={
  issuer:config.issuer,
  authorization_endpoint:config.issuer+'/oauth/authorize',
  token_endpoint:config.issuer+'/oauth/token',
  registration_endpoint:config.issuer+'/oauth/register',
  scopes_supported:[SCOPE],
  response_types_supported:['code'],
  response_modes_supported:['query'],
  grant_types_supported:['authorization_code','refresh_token'],
  code_challenge_methods_supported:['S256'],
  token_endpoint_auth_methods_supported:['none'],
  authorization_response_iss_parameter_supported:true,
  client_id_metadata_document_supported:true,
 };
 function json(res:ServerResponse,status:number,data:unknown,headers:Record<string,string>={}){
  res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store',...headers});
  res.end(JSON.stringify(data));
 }
 function page(res:ServerResponse,status:number,title:string,body:string,formTarget?:string){
  const formAction=["'self'",formTarget].filter(Boolean).join(' ');
  res.writeHead(status,{
   'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
   'Content-Security-Policy':`default-src 'none'; style-src 'unsafe-inline'; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
  });
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:28rem;margin:3rem auto;padding:0 1rem}input,button{font:inherit;padding:.5rem;margin:.25rem 0}input{width:100%;box-sizing:border-box}code{word-break:break-all}</style></head><body><h1>${escapeHtml(title)}</h1>${body}</body></html>`);
 }
 function redirect(res:ServerResponse,target:string,params:Record<string,string|undefined>){
  const url=new URL(target);
  for(const [key,value] of Object.entries(params))if(value!==undefined)url.searchParams.set(key,value);
  url.searchParams.set('iss',config.issuer);
  res.writeHead(303,{Location:url.toString(),'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});
  res.end();
 }
 async function readBody(req:IncomingMessage){
  const chunks:Buffer[]=[];let size=0;
  for await(const chunk of req){size+=chunk.length;if(size>BODY_MAX)throw new Error('BODY_TOO_LARGE');chunks.push(chunk);}
  const text=Buffer.concat(chunks).toString('utf8');
  const type=String(req.headers['content-type']??'').split(';')[0].trim().toLowerCase();
  if(type==='application/json'){const value=JSON.parse(text);if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('BODY_INVALID');return value as Record<string,unknown>;}
  return Object.fromEntries(new URLSearchParams(text)) as Record<string,unknown>;
 }
 function resourceMatches(value:unknown){
  if(value===undefined||value==='')return true;
  return typeof value==='string'&&value.replace(/\/$/,'')===config.resource;
 }
 async function resolveClient(clientId:string):Promise<ClientInfo|null>{
  const stored=store.getClient(clientId);
  if(stored&&stored.kind==='dcr')return stored;
  if(!isMetadataUrl(clientId))return null;
  const cached=metadataCache.get(clientId);
  if(cached&&cached.expires>now())return cached.client;
  let client:ClientInfo|null=null;
  try{
   const doc=await fetchMetadata(clientId) as any;
   const uris=Array.isArray(doc?.redirect_uris)?doc.redirect_uris.filter((uri:unknown)=>typeof uri==='string'):[];
   const method=doc?.token_endpoint_auth_method??'none';
   if(doc?.client_id===clientId&&uris.length&&uris.length<=20&&method==='none')client={clientId,name:clean(doc.client_name,100)||new URL(clientId).hostname,redirectUris:uris,kind:'cimd'};
   else log('oauth_rejected',{reason:'metadata_invalid'});
  }catch(error){
   log('oauth_rejected',{reason:'metadata_unavailable',detail:error instanceof Error&&/^[A-Z_]+$/.test(error.message)?error.message:'fetch_failed'});
  }
  if(metadataCache.size>=200)metadataCache.clear();
  metadataCache.set(clientId,{expires:now()+METADATA_TTL_MS,client});
  return client;
 }
 async function authorizeGet(req:IncomingMessage,res:ServerResponse){
  const query=new URL(req.url??'/',config.issuer).searchParams;
  const get=(name:string)=>query.get(name)??undefined;
  const clientId=get('client_id'),redirectUri=get('redirect_uri');
  // Until the client and redirect URI check out, errors are shown here and
  // never sent to the redirect URI.
  if(!clientId||!redirectUri)return page(res,400,'Invalid request','<p>The request has no client or redirect URI.</p>');
  const client=await resolveClient(clientId);
  if(!client)return page(res,400,'Unknown app','<p>This app is not registered and its metadata could not be used.</p>');
  if(!client.redirectUris.some(uri=>sameRedirect(uri,redirectUri))||!redirectAllowed(redirectUri,config.redirectUris)){
   log('oauth_rejected',{reason:'redirect_uri'});
   return page(res,400,'Redirect not allowed','<p>This app asked to return to an address that is not on the allow list.</p>');
  }
  const state=get('state');
  const fail=(error:string,description:string)=>redirect(res,redirectUri,{error,error_description:description,state});
  if(get('response_type')!=='code')return fail('unsupported_response_type','response_type must be code');
  const challenge=get('code_challenge');
  if(get('code_challenge_method')!=='S256'||!challenge||!/^[A-Za-z0-9_-]{43}$/.test(challenge))return fail('invalid_request','PKCE with S256 is required');
  if(!resourceMatches(get('resource')))return fail('invalid_target','unknown resource');
  for(const [id,entry] of pending)if(entry.expires<=now())pending.delete(id);
  // When full, the oldest request goes, but one that already got a password
  // stays while any other is left: the owner is typing in it. Only a wrong
  // password marks it, and those are capped by the lock.
  if(pending.size>=MAX_PENDING){
   let victim:string|undefined;
   for(const [key,item] of pending)if(!item.tried){victim=key;break;}
   pending.delete(victim??pending.keys().next().value!);
  }
  const id=randomBytes(24).toString('base64url');
  const entry:Pending={clientId,kind:client.kind,clientName:client.name,redirectUris:client.redirectUris,redirectUri,state,challenge,scope:SCOPE,expires:now()+PENDING_TTL_MS,tried:false};
  pending.set(id,entry);
  consent(res,200,id,entry);
 }
 function consent(res:ServerResponse,status:number,id:string,entry:Pending,message=''){
  const access=store.getClient(entry.clientId)?.write?'read and write':'read-only';
  page(res,status,'Allow access?',
   (message?`<p><strong>${escapeHtml(message)}</strong></p>`:'')+
   `<p><strong>${escapeHtml(entry.clientName)}</strong> wants ${access} access to your Super Productivity data through this bridge.</p>`+
   `<p>After you approve, you return to <code>${escapeHtml(new URL(entry.redirectUri).host)}</code>.</p>`+
   `<form method="post" action="/oauth/authorize"><input type="hidden" name="request" value="${id}">`+
   `<label>Owner password<input type="password" name="password" autocomplete="current-password" autofocus></label>`+
   `<button type="submit" name="action" value="approve">Allow</button> <button type="submit" name="action" value="deny">Deny</button></form>`,
   new URL(entry.redirectUri).origin);
 }
 async function authorizePost(req:IncomingMessage,res:ServerResponse){
  // The form is served from the issuer. A browser that hides the referrer sends Origin: null.
  const origin=req.headers.origin;
  if(origin!==undefined&&origin!=='null'&&origin!==config.issuer)return page(res,403,'Forbidden','<p>The form was sent from another site.</p>');
  let body:Record<string,unknown>;
  try{body=await readBody(req);}catch{return page(res,400,'Invalid request','<p>The form could not be read.</p>');}
  const id=typeof body.request==='string'?body.request:'';
  const entry=pending.get(id);
  if(!entry||entry.expires<=now()){pending.delete(id);return page(res,400,'Request expired','<p>Start again from the app.</p>');}
  if(body.action==='deny'){
   pending.delete(id);log('oauth_denied',{clientId:store.getClient(entry.clientId)?.id});
   return redirect(res,entry.redirectUri,{error:'access_denied',state:entry.state});
  }
  const locked=password.blocked('owner');
  if(locked){
   log('oauth_rejected',{reason:'password_locked'});
   return page(res,429,'Too many attempts',`<p>Sign-in is locked after ${PASSWORD_MAX_FAILURES} wrong passwords. Try again in ${Math.ceil(locked/60)} minutes.</p>`);
  }
  let stored;
  try{stored=readPasswordHash(config.passwordFile);}catch(error){
   log('oauth_rejected',{reason:error instanceof Error&&/^[A-Z_]+$/.test(error.message)?error.message:'OWNER_PASSWORD_UNREADABLE'});
   return page(res,503,'Sign-in unavailable','<p>The owner password is not configured on the server.</p>');
  }
  const typed=typeof body.password==='string'?body.password:'';
  // One check at a time, so parallel guesses cannot all start before the lock counts them.
  if(checking)return page(res,429,'Busy','<p>Another sign-in is being checked. Try again.</p>');
  checking=true;
  let correct:boolean;
  try{correct=!!typed&&typed.length<=1024&&await verifyPassword(typed,stored);}finally{checking=false;}
  if(!correct){
   const nowLocked=password.hit('owner');
   log('oauth_login_failed',nowLocked?{locked:true,minutes:PASSWORD_BLOCK_MS/60_000}:{});
   entry.tried=true;
   if(nowLocked){pending.delete(id);return page(res,429,'Too many attempts',`<p>Sign-in is locked for ${PASSWORD_BLOCK_MS/60_000} minutes.</p>`);}
   return consent(res,401,id,entry,`Wrong password. ${password.remaining('owner')} attempts left.`);
  }
  if(pending.get(id)!==entry)return page(res,400,'Request expired','<p>Start again from the app.</p>');
  pending.delete(id);
  const known=store.getClient(entry.clientId);
  // A registration can be pushed out while the form is open; it must not come back as a metadata client.
  const client=entry.kind==='dcr'?(known?.kind==='dcr'?known:null):store.upsertCimdClient(entry.clientId,entry.clientName,entry.redirectUris);
  if(!client||!client.enabled){log('oauth_rejected',{reason:client?'client_disabled':'client_missing'});return redirect(res,entry.redirectUri,{error:'access_denied',state:entry.state});}
  const code=store.createCode({clientId:entry.clientId,redirectUri:entry.redirectUri,challenge:entry.challenge,scope:entry.scope});
  log('oauth_authorized',{clientId:client.id});
  redirect(res,entry.redirectUri,{code,state:entry.state});
 }
 async function token(req:IncomingMessage,res:ServerResponse,onFailure:()=>void){
  let body:Record<string,unknown>;
  try{body=await readBody(req);}catch{return json(res,400,{error:'invalid_request'});}
  const text=(name:string)=>typeof body[name]==='string'?body[name] as string:'';
  const clientId=text('client_id');
  const failed=(status:number,error:string,reason:string)=>{onFailure();log('oauth_rejected',{reason});return json(res,status,{error});};
  if(!clientId)return failed(401,'invalid_client','client_missing');
  if(!resourceMatches(body.resource))return failed(400,'invalid_target','resource');
  const respond=(tokens:{accessToken:string;refreshToken:string;expiresIn:number},scope:string,grant:string)=>{
   log('oauth_token',{clientId:store.getClient(clientId)?.id,grant});
   json(res,200,{access_token:tokens.accessToken,token_type:'Bearer',expires_in:tokens.expiresIn,refresh_token:tokens.refreshToken,scope},{Pragma:'no-cache'});
  };
  const grant=text('grant_type');
  if(grant==='authorization_code'){
   const result=store.redeemCode(text('code'),clientId,text('redirect_uri'),text('code_verifier'));
   if(!result.ok)return failed(400,'invalid_grant','code_'+result.reason);
   return respond(store.issueTokens(clientId,result.scope,result.family),result.scope,grant);
  }
  if(grant==='refresh_token'){
   const result=store.refresh(text('refresh_token'),clientId);
   if(!result.ok)return failed(400,'invalid_grant','refresh_'+result.reason);
   return respond(result.tokens,result.scope,grant);
  }
  return failed(400,'unsupported_grant_type','grant_type');
 }
 async function register(req:IncomingMessage,res:ServerResponse){
  let body:Record<string,unknown>;
  try{body=await readBody(req);}catch{return json(res,400,{error:'invalid_client_metadata',error_description:'body must be a JSON object'});}
  const uris=body.redirect_uris;
  if(!Array.isArray(uris)||!uris.length||uris.length>10||!uris.every(uri=>typeof uri==='string'&&uri.length<=512))return json(res,400,{error:'invalid_redirect_uri',error_description:'redirect_uris is required'});
  if(!uris.every(uri=>redirectAllowed(uri,config.redirectUris))){
   log('oauth_rejected',{reason:'register_redirect_uri'});
   return json(res,400,{error:'invalid_redirect_uri',error_description:'redirect URI is not on the allow list'});
  }
  const grants=Array.isArray(body.grant_types)?body.grant_types:['authorization_code','refresh_token'];
  if(!grants.every(value=>value==='authorization_code'||value==='refresh_token'))return json(res,400,{error:'invalid_client_metadata',error_description:'unsupported grant_types'});
  const name=clean(body.client_name,100)||'Unnamed app';
  const client=store.registerClient(name,uris as string[]);
  log('oauth_registered',{clientId:client.id});
  // Every client is public: the server answers with method none whatever was asked (RFC 7591 §3.2.1).
  json(res,201,{client_id:client.clientId,client_id_issued_at:Math.floor(client.createdAt/1000),client_name:client.name,redirect_uris:client.redirectUris,grant_types:['authorization_code','refresh_token'],response_types:['code'],token_endpoint_auth_method:'none'});
 }
 return {
  config,
  resourceMetadataUrl,
  // WWW-Authenticate for a 401 on /mcp (RFC 9728 §5.1).
  challenge(invalid:boolean){return `Bearer ${invalid?'error="invalid_token", ':''}resource_metadata="${resourceMetadataUrl}"`;},
  verify(token:string){return store.verifyAccess(token);},
  routes(path:string){return path.startsWith('/.well-known/oauth-')||path.startsWith('/oauth/');},
  // Returns false when the path is not an OAuth route.
  async handle(req:IncomingMessage,res:ServerResponse,path:string,onFailure:()=>void):Promise<boolean>{
   const method=req.method??'GET';
   const cors={'Access-Control-Allow-Origin':'*','Access-Control-Allow-Methods':'GET','Access-Control-Allow-Headers':'MCP-Protocol-Version'};
   if(path==='/.well-known/oauth-protected-resource'||path==='/.well-known/oauth-protected-resource/mcp'||path==='/.well-known/oauth-authorization-server'){
    if(method==='OPTIONS'){res.writeHead(204,cors);res.end();return true;}
    if(method!=='GET'){json(res,405,{error:'method_not_allowed'},{Allow:'GET'});return true;}
    json(res,200,path==='/.well-known/oauth-authorization-server'?authorizationServer:protectedResource,{...cors,'Cache-Control':'public, max-age=300'});
    return true;
   }
   if(path==='/oauth/authorize'){
    if(method==='GET')await authorizeGet(req,res);
    else if(method==='POST')await authorizePost(req,res);
    else json(res,405,{error:'method_not_allowed'},{Allow:'GET, POST'});
    return true;
   }
   if(path==='/oauth/token'||path==='/oauth/register'){
    const origin=req.headers.origin;
    if(origin!==undefined&&!options.allowedOrigins.includes(origin)){json(res,403,{error:'forbidden_origin'});return true;}
    if(method!=='POST'){json(res,405,{error:'method_not_allowed'},{Allow:'POST'});return true;}
    if(path==='/oauth/token')await token(req,res,onFailure);else await register(req,res);
    return true;
   }
   return false;
  },
 };
}
export type OAuth=ReturnType<typeof createOAuth>;
