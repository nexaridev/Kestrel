import {app,shell} from 'electron';
import {spawn,ChildProcess} from 'node:child_process';
import {promises as fs,existsSync,createWriteStream} from 'node:fs';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
const jobs=new Map<string,{child:ChildProcess|null;tool:string;directory:string;log:string;output:string;state:string;exitCode:number|null}>();
export function networkRoot(repo:string){return app.isPackaged?path.join(path.dirname(app.getPath('exe')),'tools/network'):path.join(repo,'tools/network');}
function executable(root:string,tool:string){
 if(tool==='nmap')return [process.env.KESTREL_NMAP,path.join(process.env.ProgramFiles||'C:/Program Files','Nmap/nmap.exe'),path.join(process.env['ProgramFiles(x86)']||'C:/Program Files (x86)','Nmap/nmap.exe')].find(p=>p&&existsSync(p))||'';
 return path.join(root,tool,tool==='dbhound'?'dbhound2.py':['sqlmap','xsstrike'].includes(tool)?tool+'.py':tool+'.exe');
}
export function networkStatus(repo:string){const root=networkRoot(repo);return ['dbhound','nmap','sqlmap','subfinder','naabu','xsstrike'].map(tool=>({tool,path:executable(root,tool),installed:existsSync(executable(root,tool)||'')&&(!['dbhound','sqlmap','xsstrike'].includes(tool)||existsSync(path.join(root,'python/python.exe')))}));}
export async function networkAction(repo:string,p:any){
 if(p.action==='jobs')return [...jobs].map(([id,j])=>({id,tool:j.tool,state:j.state,directory:j.directory}));
 if(p.action==='status')return networkStatus(repo);
 if(p.action==='install-nmap'){await shell.openExternal('https://nmap.org/download#windows');return {note:'Install the official Windows package, then refresh tool status.'};}
 if(p.action==='poll'||p.action==='stop'){
  const job=jobs.get(p.job);if(!job)throw Error('Unknown network job');
  if(p.action==='stop'&&job.child){if(process.platform==='win32')spawn('taskkill',['/PID',String(job.child.pid),'/T','/F'],{windowsHide:true});else job.child.kill();}
  return {...job,child:undefined};
 }
 if(!p.authorized)throw Error('Confirm that you own the target or have permission.');
 const root=networkRoot(repo),tool=p.tool||'dbhound',file=executable(root,tool);
 if(!networkStatus(repo).some(t=>t.tool===tool&&t.installed))throw Error(tool+' is not installed. Reinstall Kestrel with Network tools, or install Nmap separately.');
 const url=new URL(p.url);if(!['http:','https:'].includes(url.protocol)||url.username||url.password)throw Error('Use an HTTP(S) URL.');
 const ua=String(p.ua||'Kestrel Network Hound/0.2.5');if(/[\r\n]/.test(ua))throw Error('Invalid User-Agent');
 const ports=String(p.ports||'80,443');if(!/^\d+(,\d+)*$/.test(ports)||ports.split(',').some(v=>+v<1||+v>65535))throw Error('Use comma-separated TCP ports.');
 const id=randomUUID(),directory=path.join(app.getPath('userData'),'network-sessions',id);await fs.mkdir(directory,{recursive:true});
 const log=path.join(directory,'output.log');
 const args:Record<string,string[]>={nmap:['-sT','-Pn','-p',ports,url.hostname],naabu:['-host',url.hostname,'-p',ports,'-scan-type','CONNECT','-silent'],subfinder:['-d',url.hostname,'-silent'],sqlmap:['-u',url.href,'--batch','--user-agent',ua,'--output-dir',directory],xsstrike:['-u',url.href,'--headers','User-Agent: '+ua,'--skip'],dbhound:[url.href,...(p.subdomains?[]:['--no-subs']),...(p.passive?[]:['--no-passive']),'--no-color','-A',ua,'-O',directory,...(p.download?[]:['--no-download'])]};
 if(tool==='dbhound'&&Array.isArray(p.args))args.dbhound.push(...p.args);
 const python=['dbhound','sqlmap','xsstrike'].includes(tool);
 const stream=createWriteStream(log,{flags:'wx'});
 const child=spawn(python?path.join(root,'python/python.exe'):file,python?[path.join(root,'run.py'),file,...args[tool]]:args[tool],{cwd:directory,shell:false,windowsHide:true,stdio:['ignore','pipe','pipe'],env:{...process.env,PYTHONIOENCODING:'utf-8',PYTHONUNBUFFERED:'1',NO_COLOR:'1'}});
 const job={child:child as ChildProcess|null,tool,directory,log,output:'',state:'running',exitCode:null as number|null};jobs.set(id,job);
 await fs.writeFile(path.join(directory,'session.json'),JSON.stringify({tool,url:url.href,started:new Date().toISOString(),args:args[tool]},null,2));
 const record=(data:Buffer)=>{stream.write(data);job.output=(job.output+data.toString('utf8')).slice(-200000);};child.stdout.on('data',record);child.stderr.on('data',record);
 stream.on('error',error=>{job.output+='\nLog error: '+error;child.kill();});
 child.on('error',error=>{job.output+='\n'+error;job.state='failed';stream.end();job.child=null;});
 child.on('close',code=>{job.exitCode=code;job.state=code===0?'completed':'failed';job.child=null;stream.end();});
 return {job:id,directory,log};
}
export function stopNetworkJobs(){for(const job of jobs.values())if(job.child){if(process.platform==='win32')spawn('taskkill',['/PID',String(job.child.pid),'/T','/F'],{windowsHide:true});else job.child.kill();}}

export async function launchNetworkConsole(repo:string,p:any,prefs:Record<string,any>){
 if(process.platform!=='win32')throw Error('Native network consoles require Windows.');
 const tool=String(p.tool||'dbhound'),root=networkRoot(repo);
 if(!networkStatus(repo).some(t=>t.tool===tool&&t.installed))throw Error(tool+' is not installed.');
 const id=randomUUID(),directory=path.join(app.getPath('userData'),'network-consoles',id);await fs.mkdir(directory,{recursive:true});
 const pythonTool=['dbhound','sqlmap','xsstrike'].includes(tool);
 const args:string[]=Array.isArray(p.args)?p.args.map(String):tool==='dbhound'?[]:prefs['network.showHelp']?[tool==='subfinder'||tool==='naabu'?'-h':'--help']:[];
 const command=pythonTool?[path.join(root,'python/python.exe'),path.join(root,'run.py'),executable(root,tool),...args]:[executable(root,tool),...args];
 const config=path.join(directory,'launch.json');await fs.writeFile(config,JSON.stringify({tool,command,prefix:pythonTool?command.slice(0,3):command.slice(0,1),directory,keepOpen:prefs['network.keepConsoleOpen'],colour:prefs['network.consoleText']},null,2));
 const literal=(s:string)=>"'"+s.replace(/'/g,"''")+"'";
 const quoted=(s:string)=>'"'+s+'"';
 const script="$p=Start-Process -FilePath "+literal(path.join(root,'python/python.exe'))+" -ArgumentList @("+literal(quoted(path.join(root,'console_entry.py')))+','+literal(quoted(config))+") -WorkingDirectory "+literal(directory)+" -WindowStyle Normal -PassThru; Write-Output $p.Id";
 return new Promise((resolve,reject)=>{const launcher=spawn('powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{windowsHide:true,shell:false});let output='',errors='';launcher.stdout.on('data',d=>output+=d);launcher.stderr.on('data',d=>errors+=d);launcher.once('error',reject);launcher.once('close',code=>code?reject(Error(errors||'Could not open console')):resolve({tool,pid:Number(output.trim()),directory,mode:'Windows console'}));});
}
