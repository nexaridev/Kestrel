import {networkAction,stopNetworkJobs,launchNetworkConsole} from './networkTools';
const logSession=Date.now().toString();
import { app, BrowserWindow, ipcMain, dialog, protocol, net, Menu } from 'electron';
import { spawn } from 'node:child_process';
import { promises as fs, existsSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash,randomUUID } from 'node:crypto';
import {schema,defaults,validate} from './preferences';

protocol.registerSchemesAsPrivileged([{scheme:'kestrel',privileges:{standard:true,secure:true,supportFetchAPI:true}}]);
app.setName('Kestrel');
app.setAppUserModelId('dev.nexaridev.kestrel');
if(process.env.KESTREL_TEST_USER_DATA)app.setPath('userData',process.env.KESTREL_TEST_USER_DATA);
const repo=path.resolve(__dirname,'../..');
const files=new Map<string,string>();
const androidReports=new Map<string,{dir:string,entries:any[],classes:any[],stamp:string}>();
async function androidStamp(file:string){
  const stat=await fs.stat(file);
  return [stat.size,stat.mtimeMs,stat.ctimeMs].join(':');
}
const nativeReports=new Map<string,{path:string;input:string;entries:any[]}>();
const children=new Set<ReturnType<typeof spawn>>();
const verified=new Set<string>();
let preferences=defaults();
let win:BrowserWindow;
const renderer=path.join(__dirname,'../dist');
const preferredBackend=path.join(repo,'dist/electron-backend/Kestrel/kestrel-cli.exe');
const backend=app.isPackaged ? path.join(path.dirname(app.getPath('exe')),'kestrel-cli.exe') : existsSync(preferredBackend)?preferredBackend:path.join(repo,'dist/new-errors/Kestrel/kestrel-cli.exe');
const python=path.join(repo,'.venv/Scripts/python.exe');
const text=(value:unknown,max=4096)=>{if(typeof value!=='string'||value.length>max||value.includes('\0'))throw new Error('Invalid request text.');return value;};
const selected=(id:unknown)=>{const file=files.get(text(id));if(!file)throw new Error('Open a file first.');return file;};
const key=(id:string,m:string,c:string)=>`${id}|${c}|${m}`;
const telemetry:Array<{command:string;duration_ms:number;status:string}>=[];
let running=0;
const waiting:Array<()=>void>=[];

async function cli(command:string,args:string[]=[]):Promise<any>{
  if(running>=2){if(waiting.length>=24)throw new Error('Too many pending analyses. Wait for the current requests to finish.');await new Promise<void>(resolve=>waiting.push(resolve));}else running++;
  const started=Date.now();let status='ok';
  try{return await executeCli(command,args);}catch(error){status='failed';throw error;}finally{telemetry.push({command,duration_ms:Date.now()-started,status});if(telemetry.length>100)telemetry.shift();const next=waiting.shift();if(next)next();else running--;}
}
async function executeCli(command:string,args:string[]=[]):Promise<any>{
  const executable=existsSync(backend)?backend:python;
  if(!existsSync(executable))throw new Error('Kestrel backend was not found. Build the Python bundle or set up the repository virtual environment.');
  const argv=executable===backend?[command,...args]:['-m','kestrel.cli',command,...args];
  return new Promise((resolve,reject)=>{
    const child=spawn(executable,argv,{cwd:app.isPackaged?path.dirname(backend):repo,windowsHide:true,shell:false,env:{...process.env,PYTHONIOENCODING:'utf-8',QT_QPA_PLATFORM:'offscreen'}});
    children.add(child);let output='',errors='',size=0,done=false;
    const timeout=Number(preferences['backend.timeoutSeconds']);
    const timer=setTimeout(()=>{child.kill();finish(new Error(`Analysis timed out after ${timeout} seconds.`));},timeout*1000);
    const finish=(error?:Error,value?:unknown)=>{if(done)return;done=true;clearTimeout(timer);children.delete(child);error?reject(error):resolve(value);};
    child.stdout.setEncoding('utf8');child.stderr.setEncoding('utf8');
    const outputLimit=Number(preferences['backend.outputMiB']);
    child.stdout.on('data',(chunk:string)=>{size+=Buffer.byteLength(chunk);if(size>outputLimit*1024*1024){child.kill();finish(new Error(`Analysis output exceeded ${outputLimit} MiB.`));}else output+=chunk;});
    child.stderr.on('data',(chunk:string)=>{if(errors.length<4096)errors+=chunk;});
    child.on('error',error=>finish(error));
    child.on('close',()=>{try{const result=JSON.parse(output);if(result.ok===false)throw new Error(result.message||result.error||'Analysis failed.');finish(undefined,result);}catch(error){finish(new Error(output?String(error):errors||'The backend returned no result.'));}});
  });
}
async function register(file:string){
  // Electron's patched fs treats an ASAR file as a virtual directory.
  const disk:typeof fs=require('original-fs').promises;
  let absolute=await disk.realpath(file);
  let stat=await disk.stat(absolute);
  if(stat.isDirectory()){
    const archive=await disk.realpath(path.join(absolute,'resources','app.asar'));
    if(path.relative(absolute,archive).startsWith('..')||path.isAbsolute(path.relative(absolute,archive)))throw new Error('Archive is outside the selected folder.');
    absolute=archive;
    stat=await disk.stat(archive);
  }
  if(!stat.isFile())throw new Error('Select a file, not a directory.');
  const existing=[...files].find(([,p])=>p===absolute);const id=existing?.[0]||randomUUID();files.set(id,absolute);
  return {id,path:absolute,name:path.basename(absolute),size:stat.size,archive:/\.(7z|zip|rar|tar|gz|bz2|xz|tgz|cab|iso|zst)$/i.test(absolute),destination:absolute.replace(/\.([^.\\/]+)$/,'$1-unpacked')};
}
async function temporary(name:string,body?:string){const dir=await fs.mkdtemp(path.join(app.getPath('temp'),'kestrel-'));const target=path.join(dir,name);if(body!==undefined)await fs.writeFile(target,body,'utf8');return {dir,target};}
async function outputDialog(name:string){const result=await dialog.showSaveDialog(win,{defaultPath:name});if(result.canceled||!result.filePath)return null;const target=path.resolve(result.filePath);if(existsSync(target))throw new Error('Choose a new output filename; existing files and inspected inputs are preserved.');return target;}
function handle(channel:string,callback:(payload:any)=>Promise<any>|any){ipcMain.handle(channel,async(event,payload)=>{if(event.sender!==win.webContents||!event.senderFrame?.url.startsWith('kestrel://app/'))throw new Error('Untrusted request origin.');const started=Date.now();let failure='';try{return await callback(payload);}catch(e){failure=String(e);throw e;}finally{await fs.mkdir(path.join(app.getPath('userData'),'logs'),{recursive:true}).catch(()=>{});await fs.appendFile(path.join(app.getPath('userData'),'logs','session-'+logSession+'.jsonl'),JSON.stringify({time:new Date().toISOString(),channel,duration_ms:Date.now()-started,error:failure})+'\n').catch(()=>{});}});}

function validateAnalysisState(state:any){
 if(!state||typeof state!=='object'||Array.isArray(state))throw new Error('Invalid analysis state.');
 for(const field of ['annotations','bookmarks','ignored','sources'])if(state[field]!==undefined&&(!Array.isArray(state[field])||state[field].length>2000))throw new Error('Invalid analysis records: '+field);
 for(const row of state.annotations||[])for(const field of ['name','container','symbol','alias','type','comment'])if(typeof row?.[field]!=='string'||row[field].length>10000)throw new Error('Unsupported or invalid annotation record.');
 for(const row of state.sources||[])if(typeof row?.name!=='string'||typeof row.container!=='string'||typeof row.mode!=='string'||typeof row.body!=='string')throw new Error('Invalid source buffer.');
 for(const row of state.bookmarks||[])if(typeof row?.name!=='string'||typeof row.container!=='string'||typeof row.scope!=='string'||typeof row.label!=='string'||!Number.isSafeInteger(row.offset)||row.offset<0)throw new Error('Invalid bookmark.');
 if((state.ignored||[]).some((value:unknown)=>typeof value!=='string'))throw new Error('Invalid ignored warning.');
 return state;
}
function handlers(){
 handle('preferences',async payload=>{
   if(payload?.key){const key=text(payload.key);const next={...preferences,[key]:validate(key,payload.reset?schema[key]?.default:payload.value)};await fs.writeFile(path.join(app.getPath('userData'),'preferences.json'),JSON.stringify(next,null,2),'utf8');preferences=next;}
   return {schema,values:preferences};
 });
 handle('window',action=>{if(action==='minimize')win.minimize();else if(action==='maximize')win.isMaximized()?win.unmaximize():win.maximize();else if(action==='close')win.close();});
 handle('open',async input=>{if(input?.path)return register(text(input.path,32768));const result=await dialog.showOpenDialog(win,{properties:['openFile'],filters:[{name:'Packages and binaries',extensions:['exe','dll','pyc','pyz','py','bin','luac','lua','class','jar','apk','dex','asar','js','png','jpg','webp']},{name:'All files',extensions:['*']}]});return result.canceled?null:register(result.filePaths[0]);});
 handle('about',async payload=>{
   const page=text(payload.page);
   if(page==='engines')return cli('backends',['status']);
   if(page==='diagnostics')return {requests:telemetry.slice(),running,queued:waiting.length,note:'Session-only timings. File paths, source and command arguments are not logged here.'};
   if(page==='support')return {version:app.getVersion(),platform:process.platform,architecture:process.arch,electron:process.versions.electron,chrome:process.versions.chrome,node:process.versions.node,packaged:app.isPackaged,backend:existsSync(backend)?'bundled':'development Python',isolation:{contextIsolation:true,nodeIntegration:false},limits:{timeoutSeconds:preferences['backend.timeoutSeconds'],outputMiB:preferences['backend.outputMiB']}};
   if(page==='kestrel')return {product:'Kestrel Recovery Workbench',version:app.getVersion(),license:'Apache-2.0',copyright:'Copyright 2026 Nexaridev',...await cli('credits')};
   throw new Error('Unknown about page.');
 });
 handle('network',async payload=>{
   if(payload?.action==='launch'){
     if(preferences['network.confirmLaunch']){const confirmation=await dialog.showMessageBox(win,{type:'question',buttons:['Cancel','Open console'],defaultId:0,cancelId:0,title:'Network Hound',message:'Use these tools only on resources you own or have permission to test.'});if(confirmation.response!==1)return {canceled:true};}
     return launchNetworkConsole(repo,payload,preferences);
   }

   if(['jobs','status','start','poll','stop','install-nmap'].includes(payload?.action))return networkAction(repo,payload);
   if(payload?.authorized!==true)throw new Error('Confirm authorization first.');
   const target=new URL(text(payload.url,4096));
   if(!['http:','https:'].includes(target.protocol)||target.username||target.password)throw new Error('Use an HTTP(S) URL without embedded credentials.');
   const ua=text(payload.ua||'Kestrel Network Hound/0.2.5',512);
   if(/[\r\n]/.test(ua))throw new Error('Invalid User-Agent');
   if(payload.action==='external')return networkAction(repo,{...payload,action:'start'});
   if(payload.action==='ports'){
     const ports=[...new Set(text(payload.ports,4096).split(',').map((v:string)=>Number(v.trim())))];
     if(!ports.length||ports.some(p=>!Number.isInteger(p)||p<1||p>65535))throw new Error('Use comma-separated TCP ports from 1 to 65535.');
     const tcp=await import('node:net');const results:any[]=[];
     for(let i=0;i<ports.length;i+=16)results.push(...await Promise.all(ports.slice(i,i+16).map(port=>new Promise(resolve=>{
       const socket=tcp.createConnection({host:target.hostname,port});let done=false;
       const finish=(state:string)=>{if(done)return;done=true;socket.destroy();resolve({port,state});};
       socket.setTimeout(1500,()=>finish('timeout'));socket.once('connect',()=>finish('open'));socket.once('error',(error:any)=>finish(error.code==='ECONNREFUSED'?'closed':error.code||'error'));
     }))));
     return {host:target.hostname,transport:'TCP',results};
   }
   const http=await import(target.protocol==='https:'?'node:https':'node:http');
   return new Promise((resolve,reject)=>{
     const req=http.get(target,{headers:{'User-Agent':ua},timeout:15000},async (res:import('node:http').IncomingMessage)=>{
       const headers=res.headers,checks=['content-security-policy','strict-transport-security','x-content-type-options','referrer-policy'];
       if(payload.action!=='download'){res.destroy();resolve({url:target.href,status:res.statusCode,headers,fingerprint:{server:headers.server,poweredBy:headers['x-powered-by']},checks:checks.map(name=>({name,present:Boolean(headers[name])})),note:'Header presence alone does not establish security. Redirects are not followed.'});return;}
       if((res.statusCode||0)>=300){res.destroy();reject(new Error('Download requires a successful response. Redirects are not followed.'));return;}
       const destination=await outputDialog(path.basename(target.pathname)||'response.bin');if(!destination){res.destroy();resolve({canceled:true});return;}
       const stream=(await import('node:fs')).createWriteStream(destination,{flags:'wx'});const {pipeline}=await import('node:stream/promises');
       try{await pipeline(res,stream);resolve({output:destination,status:res.statusCode});}catch(error){reject(error);}
     });req.once('timeout',()=>req.destroy(new Error('Request timed out')));req.once('error',reject);
   });
 });
 handle('archive',async payload=>{const file=selected(payload.id);if(payload.action==='choose'){const r=await dialog.showOpenDialog(win,{properties:['openDirectory','createDirectory']});return r.canceled?null:r.filePaths[0];}return cli('unpack',[file,'--directory',text(payload.directory,32768)]);});
 handle('logs',async()=>{const root=path.join(app.getPath('userData'),'logs');await fs.mkdir(root,{recursive:true});const files=(await fs.readdir(root)).filter(n=>/^session-\d+\.jsonl$/.test(n)).sort();return {directory:root,sessions:await Promise.all(files.map(async name=>({name,records:(await fs.readFile(path.join(root,name),'utf8')).trim().split('\n').filter(Boolean).map(line=>JSON.parse(line))})))};});
 handle('initial',()=>({version:app.getVersion(),backend:existsSync(backend)?'Bundled CLI':'Python environment',path:process.argv.slice(1).find(p=>!p.startsWith('-')&&p!=='.'&&p!==app.getAppPath()&&existsSync(p)&&path.resolve(p)!==__filename)||null}));
 handle('inspect',async payload=>{const file=selected(payload.id);const native=nativeReports.get(payload.id);const [inspection,originalModes,nativeModes]=await Promise.all([cli('inspect',[file]),cli('views',[file]),native?cli('views',[native.input,'--report',native.path]):Promise.resolve({entries:[]})]);const modes=new Map([...originalModes.entries,...nativeModes.entries].map(v=>[JSON.stringify([v.name,v.container]),v.views]));
   const android=androidReports.get(payload.id);
   const classes=android&&android.stamp===await androidStamp(file)?android.entries:[];
   const entries=[...inspection.entries,...(native?.entries||[])].map(entry=>({...entry,views:modes.get(JSON.stringify([entry.name,entry.container]))||['Hex / Bytes']}));
   return {...inspection,entries:[...classes,...entries]};
 });
 handle('view',async payload=>{
   const file=selected(payload.id),module=text(payload.module),container=text(payload.container),mode=text(payload.mode),engine=text(payload.engine||'native'),scope=text(payload.scope||'<module>');
   const args=[file,'--module',module,'--container',container];
   if(!['native','auto','pycdc'].includes(engine))throw new Error('Unknown engine.');
   if(container==='jadx'){
     const report=androidReports.get(payload.id);
     if(!report||report.stamp!==await androidStamp(file))throw new Error('Run JADX again for this file.');
     const index=report.entries.findIndex(e=>e.name===module);
     const filename=report.classes[index]?.[mode==='java'?'java':'smali'];
     if(!filename||!['java','smali'].includes(mode))throw new Error('Class view unavailable');
     return {mode,text:await fs.readFile(path.join(report.dir,'classes',filename),'utf8'),executed:false};
   }
   if(container==='native-code'||container==='native-cfg'){const report=nativeReports.get(payload.id);if(!report)throw new Error('Run Ghidra native analysis for this file first.');return cli('view',[report.input,'--module',module,'--container',container,'--report',report.path,'--mode',mode]);}
   if(mode==='rawtext'||(mode==='text'&&container==='asar')){
     return cli('view',[...args,'--mode','text','--text-page',String(Number.isSafeInteger(payload.page)?payload.page:0)]);
   }
   if(mode==='graph')return cli('graph',[...args,'--scope',scope,'--max-block-instructions',String(preferences['analysis.blockInstructions'])]);
   if(mode==='approx'){const r=await cli('decompile',[...args,'--engine',engine]);if(r.complete)verified.add(key(payload.id,module,container));return {...r,text:r.source||'',mode};}
   if(mode==='image'||mode==='audio'){
     const temp=await temporary(mode==='image'?'preview.png':'preview.audio');
     try{
       const crop=payload.crop;if(crop!==undefined&&(!Array.isArray(crop)||crop.length!==4||!crop.every((v:unknown)=>Number.isSafeInteger(v)&&Number(v)>=0)))throw new Error('Use four nonnegative integer crop coordinates.');const preview=await cli(mode==='image'?'image-preview':'export',[...args,...(mode==='image'&&crop?['--crop',...crop.map(String)]:[]),'--output',temp.target]);if(preview.preview_skipped)return {text:preview.note,...preview};const bytes=await fs.readFile(temp.target);
       if(bytes.length>24*1024*1024)throw new Error('Preview exceeds 24 MiB.');
       if(mode==='image')return {...preview,image:`data:image/png;base64,${bytes.toString('base64')}`};
       const magic=bytes.subarray(0,4).toString('ascii');const mime=magic==='RIFF'?'audio/wav':magic==='OggS'?'audio/ogg':magic==='fLaC'?'audio/flac':'audio/mpeg';
       return {audio:`data:${mime};base64,${bytes.toString('base64')}`};
     }finally{await fs.rm(temp.dir,{recursive:true,force:true});}
   }
   const allowed=['source','bytecode','lua','lua-bytecode','text','strings','hex','metadata','blob','detection','csharp','cil','pseudocode','java','javascript'];
   if(!allowed.includes(mode))throw new Error('Unsupported view.');
   return cli('view',[...args,'--mode',mode,'--engine',engine]);
 });
 handle('refine',async payload=>{const temp=await temporary('analysis.py',text(payload.body,16*1024*1024));try{return await cli('rename-source',[temp.target,'--old',text(payload.old),'--new',text(payload.new)]);}finally{await fs.rm(temp.dir,{recursive:true,force:true});}});
 const analysisOperations=new Map<string,Promise<any>>();
 handle('analysis-project',async payload=>{
   const file=selected(payload.id),record=path.join(app.getPath('userData'),'analysis-'+createHash('sha256').update(file).digest('hex')+'.json');
   const operation=async()=>{
   if(payload.action==='import'){const picked=await dialog.showOpenDialog(win,{properties:['openFile'],filters:[{name:'Kestrel analysis',extensions:['json']}]});if(picked.canceled)return null;const document=await cli('project',['read',picked.filePaths[0]]);if(path.resolve(document.input)!==path.resolve(file))throw new Error('This project belongs to a different input. Open that input first.');validateAnalysisState(document.state);return document;}
   if(payload.action==='load'){try{await fs.access(record);}catch(error:any){if(error.code==='ENOENT')return {state:{annotations:[]},note:'No matching saved analysis.'};throw error;}let document;
     try{document=await cli('project',['read',record]);}
     catch(error){
       if(!String(error).includes('The input hash differs from this analysis project'))throw error;
       // Keep edits tied to their original bytes; a rebuilt input gets a fresh
       // session. Never weaken project.read's hash check or discard the old DB.
       const archived=record.replace(/\.json$/,'.stale-'+randomUUID()+'.json');
       await fs.rename(record,archived);
       return {state:{annotations:[],sources:[]},reset:true,warning:'The file changed since the saved analysis. Started a fresh session; previous edits were preserved.',archived};
     }
     validateAnalysisState(document.state);return document;}
   validateAnalysisState(payload.state);const encoded=JSON.stringify(payload.state);if(encoded.length>4*1024*1024)throw new Error('Analysis state exceeds 4 MiB.');
   const temp=await temporary('state.json',encoded);
   try{
     const destination=payload.action==='export'?await outputDialog(path.basename(file)+'.kestrel.json'):record;if(!destination)return null;
     // The CLI binds the database to the input SHA-256. Only our own autosave file is replaced.
     const staged=await temporary('analysis.kestrel.json');
     try{const result=await cli('project',['create',staged.target,'--input',file,'--state',temp.target]);if(payload.action==='export')await fs.copyFile(staged.target,destination,1);else{const pending=destination+'.'+path.basename(staged.dir)+'.tmp';try{await fs.copyFile(staged.target,pending,1);await fs.rename(pending,destination);}finally{await fs.rm(pending,{force:true});}}return {...result,output:destination};}finally{await fs.rm(staged.dir,{recursive:true,force:true});}
   }finally{await fs.rm(temp.dir,{recursive:true,force:true});}
   };
   const previous=analysisOperations.get(record)||Promise.resolve();const pending=previous.catch(()=>{}).then(operation);analysisOperations.set(record,pending);void pending.finally(()=>{if(analysisOperations.get(record)===pending)analysisOperations.delete(record);}).catch(()=>{});return pending;
 });
 handle('callgraph',payload=>cli('analysis-graph',[selected(payload.id)]));
 handle('symbols',payload=>cli('functions',[selected(payload.id),'--module',text(payload.module),'--container',text(payload.container)]));
 handle('search',payload=>cli(payload.xref?'xref':'search',[selected(payload.id),...(payload.all?[]:['--module',text(payload.module),'--container',text(payload.container)]),text(payload.query),...(!payload.xref&&payload.decompiled?['--decompiled']:[])]));
 handle('save',async payload=>{const body=text(payload.body,16*1024*1024);const output=await outputDialog(text(payload.name||'recovered.py'));if(!output)return null;await fs.writeFile(output,body,{encoding:'utf8',flag:'wx'});return {output};});
 handle('check',async payload=>{const temp=await temporary('edited.py',text(payload.body,16*1024*1024));try{return await cli('check-source',[temp.target]);}finally{await fs.rm(temp.dir,{recursive:true,force:true});}});
 handle('build',async payload=>{
   selected(payload.id);if(!verified.has(key(payload.id,text(payload.module),text(payload.container))))throw new Error('This module has not fully verified. Export its source for review; direct EXE building stays disabled.');
   const output=await outputDialog('edited.exe');if(!output)return null;
   const temp=await temporary('edited.py',text(payload.body,16*1024*1024));try{return await cli('build',[temp.target,'--output',output]);}finally{await fs.rm(temp.dir,{recursive:true,force:true});}
 });
 handle('extract',async payload=>{const file=selected(payload.id);const result=await dialog.showOpenDialog(win,{properties:['openDirectory','createDirectory']});if(result.canceled)return null;const base=path.join(result.filePaths[0],path.parse(file).name+(payload.bytecode?'-bytecode':'-project'));let destination=base;for(let n=2;existsSync(destination);n++)destination=base+'-'+n;return cli(payload.bytecode?'extract-bytecode':'extract-project',[file,'--directory',destination,...(payload.dependencies?['--include-dependencies']:[])]);});
 handle('tool',async payload=>{
   const name=text(payload.name),file=payload.id?selected(payload.id):'';
   if(name==='jadx'){
     const temp=await temporary('classes');
     try{
       const stamp=await androidStamp(file);
       const result=await cli('decompile-apk',[file,'--directory',temp.target]);
       if(stamp!==await androidStamp(file))throw new Error('Input changed during Android analysis');
       const entries=result.classes.map((c:any,i:number)=>({
         name:c.name+' #'+(i+1),container:'jadx',kind:'user',size:0,content_type:'android-class',
         confidence:c.partial?'unresolved':'guessed',origin_path:file,provenance:{backend:'JADX',sha256:result.sha256},
         views:[...(c.java?['Java source']:[]),...(c.smali?['Smali']:[])]
       }));
       const old=androidReports.get(payload.id);
       androidReports.set(payload.id,{dir:temp.dir,entries,classes:result.classes,stamp});
       if(old)await fs.rm(old.dir,{recursive:true,force:true});
       return {backend:'JADX',classes:entries.length,partial:result.partial,errors:result.errors,warnings:result.warnings,executed:false};
     }catch(error){await fs.rm(temp.dir,{recursive:true,force:true});throw error;}
   }
   if(name==='ghidra'){
     const temp=await temporary('native-report.json');
     try{
       const options=payload.options||{};
       if(options.target!==undefined&&!['file','entry'].includes(options.target))throw new Error('Choose file or selected entry.');
       let nativeInput=file;
       if(options.target==='entry'){
         nativeInput=path.join(temp.dir,'selected.bin');
         await cli('export',[file,'--module',text(payload.module),'--container',text(payload.container),'--output',nativeInput]);
       }
       const processor=options.processor?text(options.processor,128):'';
       const base=options.baseAddress?text(options.baseAddress,18):'';
       const report=await cli('decompile-native',[nativeInput,'--output',temp.target,...(processor?['--processor',processor]:[]),...(base?['--base-address',base]:[])]);
       const entries=(report.functions||[]).map((f:any)=>({name:f.name+' @ '+f.address,container:'native-code',kind:'native',size:Buffer.byteLength(f.source||''),content_type:'c-pseudocode',confidence:f.status||'guessed',notes:report.limits,origin_path:file,provenance:{backend:'Ghidra',function:f.address,sha256:report.sha256,source_file:file,...(options.target==='entry'?{member:payload.module,container:payload.container}:{}),import_mode:report.import_mode}}));
       const old=nativeReports.get(payload.id);nativeReports.set(payload.id,{path:temp.target,input:nativeInput,entries});
       if(old)await fs.rm(path.dirname(old.path),{recursive:true,force:true});
       return {backend:'Ghidra',functions:entries.length,executed:false,note:report.limits};
     }catch(error){await fs.rm(temp.dir,{recursive:true,force:true});throw error;}
   }
   if(name==='credits'){
     let notices:string;
     if(app.isPackaged)notices=await fs.readFile(path.join(process.resourcesPath,'JAVASCRIPT-NOTICES.txt'),'utf8');
     else{const pkg=JSON.parse(await fs.readFile(path.join(repo,'electron/package.json'),'utf8'));notices=Object.entries(pkg.dependencies).map(([key,value])=>`${key} ${value}`).join('\n');}
     return {...await cli('credits'),electron_frontend:{electron:process.versions.electron,notices,license:'Apache-2.0 for Kestrel; upstream licenses are included with the package.'}};
   }
   if(['doctor','capabilities','instructions','formats'].includes(name))return cli(name);
   if(name==='sandbox-prepare'){
     const result=await dialog.showOpenDialog(win,{properties:['openDirectory','createDirectory']});if(result.canceled)return null;
     const duration=Number(payload.value||30);if(!Number.isInteger(duration)||duration<10||duration>120)throw new Error('Observation duration must be 10–120 seconds.');
     return cli('sandbox',['prepare',file,'--directory',result.filePaths[0],'--duration',String(duration)]);
   }
   if(name==='sandbox-report'){const result=await dialog.showOpenDialog(win,{properties:['openFile'],filters:[{name:'Guest telemetry',extensions:['json']}]});return result.canceled?null:cli('sandbox',['report',result.filePaths[0]]);}
   if(name==='base64'){
     const temp=await temporary('encoded.txt',text(payload.value,4*1024*1024));try{return await cli('base64',['--input',temp.target]);}finally{await fs.rm(temp.dir,{recursive:true,force:true});}
   }
   if(name==='console'){
     const parts=text(payload.value,4096).trim().split(/\s+/);
     if(parts[0]==='hound'){
       if(!parts.includes('--authorized')&&preferences['network.confirmLaunch']){const confirmation=await dialog.showMessageBox(win,{type:'question',buttons:['Cancel','Open console'],defaultId:0,cancelId:0,title:'Network Hound',message:'Use these tools only on resources you own or have permission to test.'});if(confirmation.response!==1)return {canceled:true};}
       return launchNetworkConsole(repo,{tool:'dbhound',args:parts.slice(1).filter(v=>v!=='--authorized')},preferences);
     }

     const command=text(payload.value,4096).trim().split(/\s+/);
     if(command[1]!=='.')throw new Error('Use a dot for the selected file: inspect . or pyinstaller . --onefile --noconsole');
     if(command[0]==='pyinstaller'){
       if(command.slice(2).some((arg:string)=>!['--onefile','--noconsole','--console'].includes(arg)))throw new Error('Supported build options: --onefile, --noconsole, --console.');
       if(command.includes('--console')&&command.includes('--noconsole'))throw new Error('Choose either --console or --noconsole.');
       if(!verified.has(key(payload.id,text(payload.module),text(payload.container))))throw new Error('Rebuild requires a fully verified Python module. Export incomplete source for review first.');
       const output=await outputDialog(path.parse(file).name+'-edited.exe');if(!output)return null;
       const temp=await temporary('edited.py',text(payload.body,16*1024*1024));
       try{return await cli('build',[temp.target,'--output',output,...(command.includes('--noconsole')?['--windowed']:[])]);}finally{await fs.rm(temp.dir,{recursive:true,force:true});}
     }
     if(!['inspect','detect','risk-scan','evidence','values'].includes(command[0])||command.length!==2)throw new Error('Available commands: inspect ., detect ., risk-scan ., evidence ., values ., pyinstaller . --onefile [--noconsole].');
     return cli(command[0],[file,...(command[0]==='risk-scan'?['--max-mib',String(preferences['risk.maxMiB']),'--max-findings',String(preferences['risk.maxFindings']),...(preferences['risk.includeDependencies']?['--include-dependencies']:[])]:[])]);
   }
   if(name==='cli'){
     const request=JSON.parse(text(payload.value,65536));
     const allowed=new Set(['analysis-graph','rename-source','risk-scan','deobfuscate','capabilities','instructions','credits','formats','doctor','inspect','views','view','graph','decompile','decompile-native','decompile-jvm','apk-info','decompile-apk','decompile-managed','functions','search','xref','detect','evidence','hex','values','metadata','base64','strip-code','native-session','project','scratchpad','check-source','export','export-all','extract-project','extract-bytecode','build','patch-native','backends']);
     if(!allowed.has(request.command)||!Array.isArray(request.args)||request.args.length>80)throw new Error('Use an available CLI command and an array of arguments.');
     const args:string[]=request.args.map((value:unknown)=>text(value,16384));
     const flags=new Set(['--processor','--base-address','--decompiled','--max-mib','--max-findings','--runtime','--rkey','--crop','--module','--container','--engine','--scope','--output','--directory','--include-dependencies','--report','--function','--max-functions','--timeout','--project','--old','--new','--query','--symbol','--edits','--depth','--state','--input','--changes','--python','--module-source','--windowed','--closed-world','--offset','--length','--max-block-instructions','--il','--backend','--strict-padding','--seconds']);
     for(const arg of args)if(arg.startsWith('-')&&!/^-[0-9]/.test(arg)&&!flags.has(arg))throw new Error('Use full option names and separate option values: '+arg);
     for(let i=0;i<args.length;i++){
       if(args[i]==='@file')args[i]=file;
       else if(args[i]==='@module')args[i]=text(payload.module||'');
       else if(args[i]==='@container')args[i]=text(payload.container||'');
       else if(args[i]==='--output'){
         if(args[i+1]!=='@output')throw new Error('Use @output after --output to choose a new file.');
         const output=await outputDialog('kestrel-output.json');if(!output)return null;args[++i]=output;
       }else if(args[i].startsWith('--output='))throw new Error('Use --output and @output as separate arguments.');
       else if(args[i]==='--directory'){
         if(args[i+1]!=='@directory')throw new Error('Use @directory after --directory.');
         const result=await dialog.showOpenDialog(win,{properties:['openDirectory','createDirectory']});if(result.canceled)return null;
         let destination=path.join(result.filePaths[0],'kestrel-export');for(let n=2;existsSync(destination);n++)destination=path.join(result.filePaths[0],'kestrel-export-'+n);
         args[++i]=destination;
       }else if(args[i].startsWith('--directory='))throw new Error('Use --directory and @directory as separate arguments.');
     }
     return cli(request.command,args);
   }
   if(name==='deobfuscate')return cli(name,[file,...(payload.module?['--module',text(payload.module),'--container',text(payload.container)]:[])]);
   if(name==='risk-scan')return cli(name,[file,'--max-mib',String(preferences['risk.maxMiB']),'--max-findings',String(preferences['risk.maxFindings']),...(preferences['risk.includeDependencies']?['--include-dependencies']:[])]);
   if(['detect','evidence','values'].includes(name))return cli(name,[file]);
   if(name==='metadata')return cli('metadata',['show',file]);
   if(name==='strip'){
     const temp=await temporary('edited.py',text(payload.body,16*1024*1024));try{return await cli('strip-code',[temp.target]);}finally{await fs.rm(temp.dir,{recursive:true,force:true});}
   }
   if(name==='metadata-edit'||name==='metadata-clean'){
     const output=await outputDialog(path.parse(file).name+'-edited'+path.extname(file));if(!output)return null;
     const fields=text(payload.value||'{}',65536);JSON.parse(fields);
     return cli('metadata',[name==='metadata-edit'?'edit':'clean',file,'--output',output,...(name==='metadata-edit'?['--fields',fields]:[])]);
   }
   if(name==='edit-values'){
     const output=await outputDialog(path.parse(file).name+'-edited'+path.extname(file));if(!output)return null;
     const changes=text(payload.value,65536);JSON.parse(changes);return cli('edit-values',[file,'--changes',changes,'--output',output]);
   }
   if(name==='export'){
     const output=await outputDialog(text(payload.module).split(/[\\/]/).pop()||'resource.bin');if(!output)return null;
     return cli('export',[file,'--module',text(payload.module),'--container',text(payload.container),'--output',output]);
   }
   throw new Error('Unknown tool.');
 });
 handle('workspace',async payload=>{
   const target=path.join(app.getPath('userData'),'workspace.json');
   if(payload?.save){const value=payload.value;const serialized=JSON.stringify(value);if(serialized.length>8*1024*1024)throw new Error('Workspace exceeds 8 MiB.');await fs.writeFile(target,serialized,'utf8');return true;}
   try{return JSON.parse(await fs.readFile(target,'utf8'));}catch{return null;}
 });
}
app.whenReady().then(async()=>{
 try{const stored=JSON.parse(await fs.readFile(path.join(app.getPath('userData'),'preferences.json'),'utf8'));for(const [key,value] of Object.entries(stored)){try{preferences[key]=validate(key,value);}catch{}}}catch{}
 protocol.handle('kestrel',request=>{const url=new URL(request.url);const requested=path.resolve(renderer,decodeURIComponent(url.pathname).replace(/^\//,'')||'index.html');if(url.host!=='app'||!requested.startsWith(renderer+path.sep))return new Response('Not found',{status:404});return net.fetch(pathToFileURL(requested).toString());});
 Menu.setApplicationMenu(null);
 win=new BrowserWindow({width:1540,height:980,minWidth:1000,minHeight:650,frame:false,backgroundColor:'#0b0e14',title:'Kestrel',icon:app.isPackaged?path.join(path.dirname(backend),'_internal/kestrel/ui/assets/kestrel.ico'):path.join(repo,'kestrel/ui/assets/kestrel.ico'),show:false,webPreferences:{preload:path.join(__dirname,'preload.js'),sandbox:true,contextIsolation:true,nodeIntegration:false,webSecurity:true}});
 win.webContents.setWindowOpenHandler(()=>({action:'deny'}));win.webContents.on('will-navigate',e=>e.preventDefault());win.webContents.session.setPermissionRequestHandler((_wc,_permission,callback)=>callback(false));
 handlers();win.once('ready-to-show',()=>win.show());await win.loadURL('kestrel://app/index.html');
});
app.on('window-all-closed',()=>app.quit());app.on('before-quit',()=>{stopNetworkJobs();for(const child of children)child.kill();for(const report of androidReports.values())void fs.rm(report.dir,{recursive:true,force:true}).catch(()=>{});});
