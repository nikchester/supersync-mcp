import {hashPassword} from './oauth.js';
// Prints the scrypt hash of the owner password for OWNER_PASSWORD_FILE.
// On a terminal the password is asked twice without echo; otherwise the
// first line of stdin is used, so a provisioning tool can pipe it in.
const MIN_LENGTH=12;
function readHidden(prompt:string){
 return new Promise<string>((resolve,reject)=>{
  process.stderr.write(prompt);
  const input=process.stdin;let value='';
  input.setRawMode(true);input.resume();input.setEncoding('utf8');
  const done=(error?:Error)=>{input.setRawMode(false);input.pause();input.off('data',onData);process.stderr.write('\n');error?reject(error):resolve(value);};
  function onData(chunk:string){
   for(const char of chunk){
    if(char==='\r'||char==='\n')return done();
    if(char==='\u0003')return done(new Error('CANCELLED'));
    if(char==='\u007f'||char==='\b')value=value.slice(0,-1);else value+=char;
   }
  }
  input.on('data',onData);
 });
}
async function readLine(){
 let text='';
 for await(const chunk of process.stdin)text+=chunk;
 return text.split(/\r?\n/)[0];
}
let password:string;
if(process.stdin.isTTY){
 password=await readHidden('Owner password: ');
 if(password!==await readHidden('Repeat: ')){console.error('PASSWORDS_DIFFER');process.exit(1);}
}else password=await readLine();
if(password.length<MIN_LENGTH){console.error(`OWNER_PASSWORD_TOO_SHORT (at least ${MIN_LENGTH} characters)`);process.exit(1);}
process.stdout.write(await hashPassword(password)+'\n');
