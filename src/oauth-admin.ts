import {loadOAuthConfig} from './oauth.js';
import {openOAuthStore} from './oauth-store.js';
// Lists and changes OAuth clients in OAUTH_DB_PATH. Changes apply to the
// running server at once: it reads the same database on every request.
const usage='usage: oauth-admin list | enable <id> | disable <id> | write <id> on|off | remove <id> | revoke-all';
process.umask(0o077);
const config=loadOAuthConfig({...process.env,PUBLIC_URL:process.env.PUBLIC_URL||'https://unused.invalid'})!;
const store=openOAuthStore(config.dbPath);
const [command,id,value]=process.argv.slice(2);
const day=(time:number|null)=>time?new Date(time).toISOString().slice(0,10):'-';
const ok=(done:boolean)=>{if(!done){console.error('UNKNOWN_CLIENT');process.exitCode=1;}else console.log('ok');};
switch(command){
 case 'list':
  for(const client of store.listClients())console.log([client.id,client.kind,client.enabled?'enabled':'disabled',client.write?'write':'read',`tokens=${store.activeTokens(client.clientId)}`,`created=${day(client.createdAt)}`,`used=${day(client.usedAt)}`,JSON.stringify(client.name)].join('\t'));
  break;
 case 'enable':case 'disable':ok(!!id&&store.setClient(id,{enabled:command==='enable'}));break;
 case 'write':
  if(value!=='on'&&value!=='off'){console.error(usage);process.exitCode=2;break;}
  ok(!!id&&store.setClient(id,{write:value==='on'}));break;
 case 'remove':ok(!!id&&store.removeClient(id));break;
 case 'revoke-all':console.log(`revoked ${store.revokeAll()} tokens`);break;
 default:console.error(usage);process.exitCode=2;
}
store.close();
