import {createHash,randomBytes} from 'node:crypto';
import {chmodSync,mkdirSync} from 'node:fs';
import {dirname} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
// OAuth clients, codes, and tokens. Codes and tokens are stored as SHA-256,
// so a copy of the database does not contain a usable secret.
export const ACCESS_TTL_MS=60*60_000;
export const REFRESH_TTL_MS=30*24*60*60_000;
export const CODE_TTL_MS=5*60_000;
// Registrations that never got a token are dropped after a day.
const UNUSED_CLIENT_TTL_MS=24*60*60_000;
export const MAX_UNUSED_CLIENTS=100;
export type OAuthClient={clientId:string;id:string;name:string;redirectUris:string[];kind:'dcr'|'cimd';write:boolean;enabled:boolean;createdAt:number;usedAt:number|null};
export type CodeGrant={clientId:string;redirectUri:string;challenge:string;scope:string};
export type TokenPair={accessToken:string;refreshToken:string;expiresIn:number};
export type Redeemed={ok:true;clientId:string;scope:string;family:string}|{ok:false;reason:'unknown'|'expired'|'reused'|'client_mismatch'|'redirect_mismatch'|'pkce_failed'|'disabled'};
export const tokenHash=(value:string)=>createHash('sha256').update(value).digest('hex');
// Registry ids carry a colon, which a clients.json id cannot, so the two never collide.
export const registryId=(clientId:string)=>'oauth:'+tokenHash(clientId).slice(0,12);
const secret=(prefix:string)=>prefix+randomBytes(32).toString('base64url');
function row(value:any):OAuthClient{
 return {clientId:value.client_id,id:value.id,name:value.name,redirectUris:JSON.parse(value.redirect_uris),kind:value.kind,write:value.write===1,enabled:value.enabled===1,createdAt:value.created_at,usedAt:value.used_at??null};
}
export function openOAuthStore(path:string,options:{now?:()=>number}={}){
 const now=options.now??Date.now;
 if(path!==':memory:')mkdirSync(dirname(path),{recursive:true});
 const db=new DatabaseSync(path);
 if(path!==':memory:')chmodSync(path,0o600);
 db.exec(`PRAGMA journal_mode=WAL;PRAGMA foreign_keys=ON;PRAGMA busy_timeout=2000;
 CREATE TABLE IF NOT EXISTS clients(client_id TEXT PRIMARY KEY,id TEXT NOT NULL UNIQUE,name TEXT NOT NULL,redirect_uris TEXT NOT NULL,kind TEXT NOT NULL,write INTEGER NOT NULL DEFAULT 0,enabled INTEGER NOT NULL DEFAULT 1,created_at INTEGER NOT NULL,used_at INTEGER);
 CREATE TABLE IF NOT EXISTS codes(hash TEXT PRIMARY KEY,client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,redirect_uri TEXT NOT NULL,challenge TEXT NOT NULL,scope TEXT NOT NULL,family TEXT NOT NULL,used INTEGER NOT NULL DEFAULT 0,expires_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY,kind TEXT NOT NULL,client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,family TEXT NOT NULL,scope TEXT NOT NULL,used INTEGER NOT NULL DEFAULT 0,expires_at INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS tokens_family ON tokens(family);`);
 const prune=()=>{
  const time=now();
  db.prepare('DELETE FROM codes WHERE expires_at<=?').run(time);
  db.prepare('DELETE FROM tokens WHERE expires_at<=?').run(time);
  db.prepare("DELETE FROM clients WHERE kind='dcr' AND used_at IS NULL AND created_at<=?").run(time-UNUSED_CLIENT_TTL_MS);
 };
 const revokeFamily=(family:string)=>{db.prepare('DELETE FROM tokens WHERE family=?').run(family);};
 function issue(clientId:string,scope:string,family:string):TokenPair{
  const time=now(),accessToken=secret('spa_'),refreshToken=secret('spr_');
  const insert=db.prepare('INSERT INTO tokens(hash,kind,client_id,family,scope,expires_at) VALUES(?,?,?,?,?,?)');
  insert.run(tokenHash(accessToken),'access',clientId,family,scope,time+ACCESS_TTL_MS);
  insert.run(tokenHash(refreshToken),'refresh',clientId,family,scope,time+REFRESH_TTL_MS);
  db.prepare('UPDATE clients SET used_at=? WHERE client_id=?').run(time,clientId);
  return {accessToken,refreshToken,expiresIn:ACCESS_TTL_MS/1000};
 }
 const getClient=(clientId:string)=>{const found=db.prepare('SELECT * FROM clients WHERE client_id=?').get(clientId);return found?row(found):null;};
 const findById=(id:string)=>{const found=db.prepare('SELECT * FROM clients WHERE id=?').get(id);return found?row(found):null;};
 return {
  close(){db.close();},
  getClient,findById,
  listClients(){return db.prepare('SELECT * FROM clients ORDER BY created_at').all().map(row);},
  registerClient(name:string,redirectUris:string[]){
   prune();
   // A flood of registrations pushes out the oldest unused ones instead of
   // locking registration. One that already holds a code goes last, so a
   // sign-in that is being finished survives a short burst.
   const unused=db.prepare("SELECT COUNT(*) AS n FROM clients WHERE kind='dcr' AND used_at IS NULL").get() as {n:number};
   if(unused.n>=MAX_UNUSED_CLIENTS)db.prepare("DELETE FROM clients WHERE client_id IN (SELECT client_id FROM clients WHERE kind='dcr' AND used_at IS NULL ORDER BY EXISTS(SELECT 1 FROM codes WHERE codes.client_id=clients.client_id),created_at,rowid LIMIT ?)").run(unused.n-MAX_UNUSED_CLIENTS+1);
   const clientId=randomBytes(18).toString('base64url');
   db.prepare("INSERT INTO clients(client_id,id,name,redirect_uris,kind,created_at) VALUES(?,?,?,?,'dcr',?)").run(clientId,registryId(clientId),name,JSON.stringify(redirectUris),now());
   return getClient(clientId)!;
  },
  // A metadata-document client gets its row on first consent. Later documents
  // refresh the name and redirect URIs but keep write and enabled.
  upsertCimdClient(clientId:string,name:string,redirectUris:string[]){
   db.prepare("INSERT INTO clients(client_id,id,name,redirect_uris,kind,created_at) VALUES(?,?,?,?,'cimd',?) ON CONFLICT(client_id) DO UPDATE SET name=excluded.name,redirect_uris=excluded.redirect_uris").run(clientId,registryId(clientId),name,JSON.stringify(redirectUris),now());
   return getClient(clientId)!;
  },
  createCode(grant:CodeGrant){
   const code=secret('spc_');
   db.prepare('INSERT INTO codes(hash,client_id,redirect_uri,challenge,scope,family,expires_at) VALUES(?,?,?,?,?,?,?)').run(tokenHash(code),grant.clientId,grant.redirectUri,grant.challenge,grant.scope,randomBytes(12).toString('base64url'),now()+CODE_TTL_MS);
   return code;
  },
  // A code works once. A second use revokes everything issued from it (RFC 9700 §4.2.4).
  redeemCode(code:string,clientId:string,redirectUri:string,verifier:string):Redeemed{
   const hash=tokenHash(code);
   const found=db.prepare('SELECT codes.*,clients.enabled FROM codes JOIN clients USING(client_id) WHERE hash=?').get(hash) as any;
   if(!found)return {ok:false,reason:'unknown'};
   if(found.expires_at<=now())return {ok:false,reason:'expired'};
   if(found.client_id!==clientId)return {ok:false,reason:'client_mismatch'};
   if(db.prepare('UPDATE codes SET used=1 WHERE hash=? AND used=0').run(hash).changes!==1){revokeFamily(found.family);return {ok:false,reason:'reused'};}
   if(found.redirect_uri!==redirectUri)return {ok:false,reason:'redirect_mismatch'};
   if(createHash('sha256').update(verifier).digest('base64url')!==found.challenge)return {ok:false,reason:'pkce_failed'};
   if(found.enabled!==1)return {ok:false,reason:'disabled'};
   return {ok:true,clientId,scope:found.scope,family:found.family};
  },
  issueTokens(clientId:string,scope:string,family:string){prune();return issue(clientId,scope,family);},
  // Each refresh token works once and is replaced. Presenting a used one
  // revokes the whole family, since either the client or a thief is replaying it.
  refresh(refreshToken:string,clientId:string):{ok:true;tokens:TokenPair;scope:string}|{ok:false;reason:'unknown'|'expired'|'reused'|'client_mismatch'|'disabled'}{
   const hash=tokenHash(refreshToken);
   const found=db.prepare("SELECT tokens.*,clients.enabled FROM tokens JOIN clients USING(client_id) WHERE hash=? AND tokens.kind='refresh'").get(hash) as any;
   if(!found)return {ok:false,reason:'unknown'};
   if(found.expires_at<=now())return {ok:false,reason:'expired'};
   if(found.client_id!==clientId)return {ok:false,reason:'client_mismatch'};
   if(db.prepare('UPDATE tokens SET used=1 WHERE hash=? AND used=0').run(hash).changes!==1){revokeFamily(found.family);return {ok:false,reason:'reused'};}
   if(found.enabled!==1)return {ok:false,reason:'disabled'};
   return {ok:true,tokens:issue(clientId,found.scope,found.family),scope:found.scope};
  },
  verifyAccess(accessToken:string){
   const found=db.prepare("SELECT clients.id,clients.write,clients.enabled,tokens.expires_at FROM tokens JOIN clients USING(client_id) WHERE hash=? AND tokens.kind='access'").get(tokenHash(accessToken)) as any;
   if(!found||found.expires_at<=now())return {ok:false as const,reason:'mismatch' as const};
   if(found.enabled!==1)return {ok:false as const,reason:'disabled' as const};
   return {ok:true as const,client:{id:String(found.id),write:found.write===1}};
  },
  setClient(id:string,change:{write?:boolean;enabled?:boolean}){
   const found=findById(id);
   if(!found)return false;
   db.prepare('UPDATE clients SET write=?,enabled=? WHERE id=?').run(Number(change.write??found.write),Number(change.enabled??found.enabled),id);
   if(change.enabled===false)db.prepare('DELETE FROM tokens WHERE client_id=?').run(found.clientId);
   return true;
  },
  removeClient(id:string){return db.prepare('DELETE FROM clients WHERE id=?').run(id).changes===1;},
  revokeAll(){return Number(db.prepare('DELETE FROM tokens').run().changes);},
  activeTokens(clientId:string){return (db.prepare("SELECT COUNT(*) AS n FROM tokens WHERE client_id=? AND kind='refresh' AND used=0 AND expires_at>?").get(clientId,now()) as {n:number}).n;},
 };
}
export type OAuthStore=ReturnType<typeof openOAuthStore>;
