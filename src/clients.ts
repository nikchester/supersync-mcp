import {createHash,timingSafeEqual} from 'node:crypto';
import {readFileSync,statSync} from 'node:fs';
import {z} from 'zod';
// Each client has its own revocable key. Only the SHA-256 of the key is
// stored, so the file can be read without exposing a usable secret.
const clientSchema=z.object({
 id:z.string().regex(/^[A-Za-z0-9_-]{1,64}$/),
 keySha256:z.string().regex(/^[0-9a-fA-F]{64}$/),
 write:z.boolean().default(false),
 enabled:z.boolean().default(true),
}).strict();
export type Client={id:string;write:boolean;enabled:boolean;keyHash:Buffer};
export type ClientMatch={ok:true;client:Client}|{ok:false;reason:'mismatch'|'disabled'};
export type ClientSource={match(presented:string):ClientMatch};
export function hashKey(key:string){return createHash('sha256').update(key).digest();}
export function parseClients(input:unknown):Client[]{
 const parsed=z.object({clients:z.array(clientSchema).max(1000)}).strict().safeParse(input);
 if(!parsed.success)throw new Error('CLIENTS_CONFIG_INVALID');
 const ids=new Set<string>(),hashes=new Set<string>();
 return parsed.data.clients.map(entry=>{
  const hash=entry.keySha256.toLowerCase();
  if(ids.has(entry.id)||hashes.has(hash))throw new Error('CLIENTS_CONFIG_INVALID');
  ids.add(entry.id);hashes.add(hash);
  return {id:entry.id,write:entry.write,enabled:entry.enabled,keyHash:Buffer.from(hash,'hex')};
 });
}
// The legacy single key keeps its old meaning: writes follow MCP_ALLOW_WRITES.
export function defaultClient(accessKey:string):Client{
 return {id:'default',write:true,enabled:true,keyHash:hashKey(accessKey)};
}
// Every entry is compared in constant time, and the loop does not stop at the
// first match, so timing does not reveal which entry or how many matched.
export function matchClient(clients:readonly Client[],presented:string):ClientMatch{
 const actual=hashKey(presented);
 let found:Client|undefined;
 for(const client of clients)if(timingSafeEqual(actual,client.keyHash)&&!found)found=client;
 if(!found)return {ok:false,reason:'mismatch'};
 if(!found.enabled)return {ok:false,reason:'disabled'};
 return {ok:true,client:found};
}
export function staticClients(clients:readonly Client[]):ClientSource{
 return {match:presented=>matchClient(clients,presented)};
}
function readClientsFile(path:string){
 if((statSync(path).mode & 0o077)!==0)throw new Error('CLIENTS_FILE_PERMISSIONS');
 let input:unknown;
 try{input=JSON.parse(readFileSync(path,'utf8'));}catch{throw new Error('CLIENTS_CONFIG_INVALID');}
 return parseClients(input);
}
function signature(path:string){
 try{const stat=statSync(path);return `${stat.ino}:${stat.size}:${stat.mtimeMs}:${stat.ctimeMs}:${stat.mode}`;}
 catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return 'missing';throw error;}
}
export type RegistryOptions={
 path:string;
 // Used only while the clients file is absent.
 legacyKey:()=>string;
 checkIntervalMs?:number;
 now?:()=>number;
};
// Reads the clients file at startup and again when its inode, size, mode,
// mtime, or ctime changes (ctime and mode catch a lone chmod), checked at most once per interval on the request path. A startup
// error stops the process. A later broken file rejects every key until it is
// fixed, so a typo cannot keep a revoked key working.
export function createClientRegistry(options:RegistryOptions){
 const interval=options.checkIntervalMs??5000,now=options.now??Date.now;
 const load=(seen:string):Client[]=>seen==='missing'?[defaultClient(options.legacyKey())]:readClientsFile(options.path);
 let seen=signature(options.path);
 let clients=load(seen);
 let checked=now();
 const announce=()=>console.info(JSON.stringify({event:'clients_loaded',source:seen==='missing'?'access_key':'clients_file',clients:clients.length,enabled:clients.filter(c=>c.enabled).length}));
 announce();
 function refresh(){
  const time=now();
  if(time-checked<interval)return;
  checked=time;
  let next:string;
  try{next=signature(options.path);}catch{next='unreadable';}
  if(next===seen)return;
  seen=next;
  try{
   if(next==='unreadable')throw new Error('CLIENTS_FILE_UNREADABLE');
   clients=load(next);announce();
  }catch(error){
   clients=[];
   const reason=error instanceof Error&&/^[A-Z_]+$/.test(error.message)?error.message:'CLIENTS_RELOAD_FAILED';
   console.warn(JSON.stringify({event:'clients_reload_failed',reason}));
  }
 }
 return {
  match(presented:string){refresh();return matchClient(clients,presented);},
  clients(){refresh();return clients.map(({id,write,enabled})=>({id,write,enabled}));},
 };
}
