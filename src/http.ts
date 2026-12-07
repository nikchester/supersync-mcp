import {createServer,type IncomingMessage,type ServerResponse} from 'node:http';
import {makeServer} from './tools.js';
import {StreamableHTTPServerTransport} from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {bearerMatches} from './auth.js';
import type {ServerConfig} from './config.js';
import type {Account} from './accounts.js';
import type {ClientSource} from './clients.js';
import type {createSync} from './sync.js';
import type {createWriter} from './write.js';
import {allowedHostHeaders,hostAllowed} from './hosts.js';
import {createRateLimiter} from './rate-limit.js';
import type {OAuth} from './oauth.js';
export type Runtime={sync:ReturnType<typeof createSync>;writer:ReturnType<typeof createWriter>};
export type HttpOptions={
 settings:ServerConfig;
 clients:ClientSource;
 account:Account;
 runtime:(account:Account)=>Runtime;
 // Shared secret from a trusted proxy. Without it X-Forwarded-For is ignored.
 proxyToken?:string;
 // OAuth 2.1 endpoints and tokens, when PUBLIC_URL is set.
 oauth?:OAuth|null;
 now?:()=>number;
};
function send(res:ServerResponse,status:number,data:unknown,headers:Record<string,string>={}){
 if(res.headersSent||res.writableEnded)return;
 res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store',...headers});
 res.end(JSON.stringify(data));
}
function socketAddress(req:IncomingMessage){
 const address=req.socket.remoteAddress??'unknown';
 return address.startsWith('::ffff:')?address.slice(7):address;
}
// X-Forwarded-For is client-controlled unless it comes from the proxy that
// knows the shared secret. That proxy sets it, so the last entry is its view.
function clientAddress(req:IncomingMessage,proxyToken:string|undefined){
 const marker=req.headers['x-supersync-proxy'],forwarded=req.headers['x-forwarded-for'];
 if(!proxyToken||typeof marker!=='string'||typeof forwarded!=='string'||!bearerMatches(marker,proxyToken))return socketAddress(req);
 const last=forwarded.split(',').map(value=>value.trim()).filter(Boolean).at(-1);
 return last&&last.length<=64?last:socketAddress(req);
}
// Only the JSON-RPC method and the tool name are logged, never arguments.
function describe(body:unknown){
 if(Array.isArray(body))return {method:'batch'};
 if(!body||typeof body!=='object')return {method:'other'};
 const {method,params}=body as {method?:unknown;params?:{name?:unknown}};
 if(method==='tools/call'){
  const name=params&&typeof params==='object'?params.name:undefined;
  return {method,tool:typeof name==='string'&&/^[A-Za-z0-9_.-]{1,64}$/.test(name)?name:'invalid'};
 }
 return {method:['initialize','tools/list','notifications/initialized','ping'].includes(String(method))?String(method):'other'};
}
export function createHttpServer(options:HttpOptions){
 const {settings,clients,account,runtime,proxyToken}=options,oauth=options.oauth??null;
 const now=options.now??Date.now;
 // Unauthenticated requests are counted per address, authenticated ones per
 // client, and wrong keys per address with a longer block.
 const addresses=createRateLimiter(settings.rateLimitAddressMax,settings.rateLimitWindowMs,{now});
 const failures=createRateLimiter(settings.authFailureMax,settings.rateLimitWindowMs,{blockMs:settings.authBlockMs,now});
 const perClient=createRateLimiter(settings.rateLimitMax,settings.rateLimitWindowMs,{now});
 const origins=new Set(settings.allowedOrigins);
 const server=createServer(async(req,res)=>{
  const started=now();
  const path=(req.url??'').split('?')[0];
  if(path==='/healthz'&&req.method==='GET')return send(res,200,{status:'ok'});
  const oauthRoute=oauth?.routes(path)??false;
  if(path!=='/mcp'&&!oauthRoute)return send(res,404,{error:'not_found'});
  const address=clientAddress(req,proxyToken);
  const limited=(retryAfter:number,clientId?:string)=>{
   console.warn(JSON.stringify({event:'request_rejected',reason:'rate_limited',...(clientId?{clientId}:{}),status:429}));
   return send(res,429,{error:'rate_limited'},{'Retry-After':String(retryAfter)});
  };
  const retryAfter=Math.max(failures.blocked(address),addresses.blocked(address));
  if(retryAfter)return limited(retryAfter);
  const reject=(status:number,error:string,headers:Record<string,string>={})=>{
   addresses.hit(address);
   if(status!==401)console.warn(JSON.stringify({event:'request_rejected',reason:error,status}));
   return send(res,status,{error},headers);
  };
  const port=req.socket.localPort??settings.port;
  const allowed=allowedHostHeaders(settings.allowedHosts,port);
  if(!hostAllowed(req.headers.host,allowed))return reject(403,'forbidden_host');
  if(oauth&&oauthRoute){
   // Every OAuth request is unauthenticated, so each one counts for the address.
   // A wrong code or refresh token also counts as a wrong key.
   addresses.hit(address);
   const failed=()=>{if(failures.hit(address))console.warn(JSON.stringify({event:'auth_blocked',address,seconds:Math.round(settings.authBlockMs/1000)}));};
   try{if(!(await oauth.handle(req,res,path,failed)))send(res,404,{error:'not_found'});}
   catch{send(res,500,{error:'oauth_failed'});}
   return;
  }
  const origin=req.headers.origin;
  if(origin!==undefined&&!origins.has(origin))return reject(403,'forbidden_origin');
  if(req.method!=='POST'){res.setHeader('Allow','POST');return reject(405,'method_not_allowed');}
  // With OAuth on, a 401 points the client at the resource metadata (RFC 9728).
  const challenge=(invalid:boolean)=>({'WWW-Authenticate':oauth?oauth.challenge(invalid):'Bearer'});
  const header=req.headers.authorization;
  if(!header?.startsWith('Bearer ')){
   console.warn(JSON.stringify({event:'auth_rejected',reason:'missing'}));
   return reject(401,'unauthorized',challenge(false));
  }
  // Static keys first, then OAuth access tokens.
  const presented=header.slice('Bearer '.length);
  let matched:{ok:true;client:{id:string;write:boolean}}|{ok:false;reason:string}=clients.match(presented);
  if(!matched.ok&&matched.reason==='mismatch'&&oauth){try{matched=oauth.verify(presented);}catch{return send(res,500,{error:'auth_failed'});}}
  if(!matched.ok){
   console.warn(JSON.stringify({event:'auth_rejected',reason:matched.reason}));
   if(failures.hit(address))console.warn(JSON.stringify({event:'auth_blocked',address,seconds:Math.round(settings.authBlockMs/1000)}));
   return reject(401,'unauthorized',challenge(true));
  }
  const client=matched.client;
  const budget=perClient.take(client.id);
  if(!budget.ok)return limited(budget.retryAfter,client.id);
  let body:unknown;
  res.once('close',()=>console.info(JSON.stringify({event:'mcp_request',clientId:client.id,...describe(body),status:res.statusCode,ms:now()-started})));
  if(Number(req.headers['content-length']??0)>65536)return send(res,413,{error:'request_too_large'});
  const chunks:Buffer[]=[];let size=0;
  try{for await(const chunk of req){size+=chunk.length;if(size>65536){send(res,413,{error:'request_too_large'});return;}chunks.push(chunk);}}
  catch{return;}
  try{body=JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{return send(res,400,{error:'invalid_json'});}
  const selected=runtime(account);
  const mcp=makeServer(selected.sync.current,settings.allowWrites&&client.write,selected.writer);
  const transport=new StreamableHTTPServerTransport({
   sessionIdGenerator:undefined,enableJsonResponse:true,
   enableDnsRebindingProtection:true,allowedHosts:[...allowed],
  });
  res.on('close',()=>{void transport.close();void mcp.close();});
  try{
   await mcp.connect(transport);
   await transport.handleRequest(req,res,body);
  }catch{if(!res.headersSent)send(res,500,{error:'mcp_failed'});}
 });
 return server;
}
