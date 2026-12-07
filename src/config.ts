import {readFileSync,statSync} from 'node:fs';
import {z} from 'zod';
const httpsUrl=z.string().url().refine(value=>{const u=new URL(value);return u.protocol==='https:'&&!u.username&&!u.password&&!u.search&&!u.hash;});
const schema=z.object({baseUrl:httpsUrl,accessToken:z.string().min(1),encryptionPassword:z.string().min(1)}).strict();
export function loadCredentials(path='secrets/supersync.json'){
 if((statSync(path).mode & 0o077)!==0)throw new Error('CREDENTIAL_FILE_PERMISSIONS');
 const parsed=schema.safeParse(JSON.parse(readFileSync(path,'utf8')));
 if(!parsed.success)throw new Error('CREDENTIALS_NOT_CONFIGURED');
 return parsed.data;
}
const MIN_ACCESS_KEY_BYTES=32;
function flag(value:string|undefined,fallback:boolean){
 if(value===undefined||value==='')return fallback;
 if(['1','true','yes','on'].includes(value.toLowerCase()))return true;
 if(['0','false','no','off'].includes(value.toLowerCase()))return false;
 return undefined;
}
const serverSchema=z.object({
 listenHost:z.string().min(1),
 port:z.coerce.number().int().min(1).max(65535),
 allowWrites:z.boolean(),
 allowedHosts:z.array(z.string().min(1)).min(1),
 rateLimitMax:z.coerce.number().int().min(1).max(100_000),
 rateLimitWindowMs:z.coerce.number().int().min(1000).max(3_600_000),
 rateLimitAddressMax:z.coerce.number().int().min(1).max(100_000),
 authFailureMax:z.coerce.number().int().min(1).max(10_000),
 authBlockMs:z.coerce.number().int().min(1000).max(86_400_000),
 allowedOrigins:z.array(z.string().refine(value=>{try{return new URL(value).origin===value;}catch{return false;}})),
 timeZone:z.string().min(1),
 dayStartHour:z.coerce.number().int().min(0).max(23),
 changeLogPath:z.string().regex(/^data\/changes\/[A-Za-z0-9._-]+$/),
 changeLogMaxBytes:z.coerce.number().int().min(256).max(32*1024*1024),
});
export function loadServerConfig(env:NodeJS.ProcessEnv=process.env){
 const allowWrites=flag(env.MCP_ALLOW_WRITES,false);
 const list=(value:string|undefined)=>(value??'').split(',').map(item=>item.trim()).filter(Boolean);
 const configured=list(env.ALLOWED_HOSTS??'127.0.0.1,localhost');
 const parsed=serverSchema.safeParse({
  listenHost:env.LISTEN_HOST??'0.0.0.0',
  port:env.PORT??1901,
  allowWrites,
  allowedHosts:[...new Set([...configured,'127.0.0.1','localhost'])],
  rateLimitMax:env.RATE_LIMIT_MAX??120,
  rateLimitWindowMs:env.RATE_LIMIT_WINDOW_MS??60_000,
  rateLimitAddressMax:env.RATE_LIMIT_ADDRESS_MAX||60,
  authFailureMax:env.AUTH_FAILURE_MAX||10,
  authBlockMs:env.AUTH_BLOCK_MS||15*60_000,
  allowedOrigins:[...new Set(list(env.ALLOWED_ORIGINS))],
  timeZone:(env.TZ??'').trim()||'Europe/Brussels',
  dayStartHour:env.DAY_START_HOUR===undefined||env.DAY_START_HOUR===''?4:env.DAY_START_HOUR,
  changeLogPath:env.CHANGE_LOG_PATH||'data/changes/changes.jsonl',
  changeLogMaxBytes:env.CHANGE_LOG_MAX_BYTES||1024*1024,
 });
 if(!parsed.success||allowWrites===undefined)throw new Error('SERVER_CONFIG_INVALID');
 try{new Intl.DateTimeFormat('en-CA',{timeZone:parsed.data.timeZone});}catch{throw new Error('SERVER_CONFIG_INVALID');}
 return parsed.data;
}
// A secret comes from a private file, or from the environment when the file
// is absent. If both are set they must agree.
function loadSecret(envValue:string|undefined,path:string,name:string){
 let fileValue:string|undefined;
 try{
  if((statSync(path).mode & 0o077)!==0)throw new Error(name+'_FILE_PERMISSIONS');
  fileValue=readFileSync(path,'utf8').replace(/\r?\n$/,'');
 }catch(error){
  if(error instanceof Error&&error.message===name+'_FILE_PERMISSIONS')throw error;
  if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;
 }
 if(fileValue!==undefined&&envValue!==undefined&&envValue!==fileValue)throw new Error(name+'_MISMATCH');
 const value=fileValue??envValue;
 if(!value)return undefined;
 if(Buffer.byteLength(value)<MIN_ACCESS_KEY_BYTES)throw new Error(name+'_TOO_SHORT');
 return value;
}
export function loadAccessKey(env:NodeJS.ProcessEnv=process.env,path=env.ACCESS_KEY_FILE??'secrets/access.key'){
 const key=loadSecret(env.ACCESS_KEY,path,'ACCESS_KEY');
 if(!key)throw new Error('ACCESS_KEY_NOT_CONFIGURED');
 return key;
}
// Shared secret a trusted reverse proxy sends in X-SuperSync-Proxy. Without it,
// X-Forwarded-For is never trusted. Optional.
export function loadProxyToken(env:NodeJS.ProcessEnv=process.env,path=env.PROXY_TOKEN_FILE??'secrets/proxy.token'){
 return loadSecret(env.PROXY_TOKEN,path,'PROXY_TOKEN');
}
export type ServerConfig=ReturnType<typeof loadServerConfig>;
