import {loadAccessKey,loadProxyToken,loadServerConfig} from './config.js';
import {loadSingleAccount,type Account} from './accounts.js';
import {createClientRegistry} from './clients.js';
import {createSync} from './sync.js';
import {createWriter} from './write.js';
import {createHttpServer,type Runtime} from './http.js';
import {createOAuth,loadOAuthConfig,readPasswordHash} from './oauth.js';
import {openOAuthStore} from './oauth-store.js';
const settings=loadServerConfig();
process.umask(0o077);
const clients=createClientRegistry({path:process.env.MCP_CLIENTS_FILE??'secrets/clients.json',legacyKey:()=>loadAccessKey()});
const proxyToken=loadProxyToken();
const account=loadSingleAccount();
const oauthConfig=loadOAuthConfig();
// The public host must pass the Host check, and a missing password stops the process.
if(oauthConfig){readPasswordHash(oauthConfig.passwordFile);settings.allowedHosts=[...new Set([...settings.allowedHosts,new URL(oauthConfig.issuer).host])];}
const oauth=oauthConfig&&createOAuth({config:oauthConfig,store:openOAuthStore(oauthConfig.dbPath),allowedOrigins:settings.allowedOrigins});
const runtimes=new Map<string,Runtime>();
function runtime(value:Account):Runtime{
 let current=runtimes.get(value.identity);
 if(!current){const sync=createSync(value);current={sync,writer:createWriter(value,sync)};runtimes.set(value.identity,current);}
 return current;
}
const server=createHttpServer({settings,clients,account,runtime,proxyToken,oauth});
server.requestTimeout=30000;server.headersTimeout=10000;
server.listen(settings.port,settings.listenHost,()=>console.log(`MCP listening on ${settings.listenHost}:${settings.port} (writes ${settings.allowWrites?'enabled':'disabled'}, OAuth ${oauth?'on':'off'})`));
void runtime(account).sync.warm();
