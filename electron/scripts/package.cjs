const fs=require('node:fs/promises');
const path=require('node:path');
(async()=>{
 const {packager}=await import('@electron/packager');
 const appRoot=path.resolve(__dirname,'..'),repo=path.resolve(appRoot,'..');
 const tag=process.env.KESTREL_PACKAGE_TAG||'electron';
 if(!/^[A-Za-z0-9_-]{1,40}$/.test(tag))throw new Error('Package tag must be a simple directory name.');
 const outputs=await packager({dir:appRoot,out:path.join(repo,'dist',tag),name:'Kestrel',platform:'win32',arch:'x64',electronVersion:require('electron/package.json').version,icon:path.join(repo,'kestrel/ui/assets/kestrel.ico'),asar:true,prune:false,overwrite:true,ignore:[/^\/node_modules($|\/)/,/^\/src($|\/)/,/^\/main($|\/)/,/^\/tests($|\/)/,/^\/scripts($|\/)/,/^\/package-lock\.json$/,/^\/tsconfig/,/^\/vite\.config/],win32metadata:{CompanyName:'Nexaridev',FileDescription:'Kestrel Recovery Workbench',ProductName:'Kestrel',InternalName:'Kestrel',OriginalFilename:'Kestrel.exe'},appCopyright:'Copyright 2026 Nexaridev',appVersion:require('../package.json').version});
 if(!require('node:fs').existsSync(path.join(repo,'tools/network/python/python.exe')))throw Error('Build network tools first: python scripts/build_network_tools.py');
 for(const output of outputs){
  await fs.cp(path.join(repo,'tools/network'),path.join(output,'tools/network'),{recursive:true});
  const backend=process.env.KESTREL_BACKEND_DIR?path.resolve(process.env.KESTREL_BACKEND_DIR):path.join(repo,'dist/electron-backend/Kestrel');
  for(const entry of await fs.readdir(backend)){if(entry==='Kestrel.exe')continue;await fs.cp(path.join(backend,entry),path.join(output,entry),{recursive:true});}
  for(const file of ['LICENSE','NOTICE'])await fs.copyFile(path.join(repo,file),path.join(output,'resources',file));
  const lock=JSON.parse(await fs.readFile(path.join(appRoot,'package-lock.json'),'utf8'));
  const credits=[];
  for(const [relative,pkg] of Object.entries(lock.packages||{})){
   if(!relative||pkg.dev)continue;
   const source=path.join(appRoot,relative);let metadata;try{metadata=JSON.parse(await fs.readFile(path.join(source,'package.json'),'utf8'));}catch{continue;}
   const destination=path.join(output,'resources/licenses/javascript',metadata.name.replaceAll('/','_'));
   for(const filename of await fs.readdir(source))if(/^(licen[sc]e|copying|notice)(\.|$)/i.test(filename)){
    const stat=await fs.stat(path.join(source,filename));if(stat.isFile()){await fs.mkdir(destination,{recursive:true});await fs.copyFile(path.join(source,filename),path.join(destination,filename));}
   }
   credits.push(`${metadata.name} ${metadata.version} — ${metadata.license||'see package license'} — ${typeof metadata.repository==='string'?metadata.repository:metadata.repository?.url||metadata.homepage||''}`);
  }
  await fs.writeFile(path.join(output,'resources/JAVASCRIPT-NOTICES.txt'),'Kestrel Electron interface\nCopyright 2026 Nexaridev\n\nElectron/Chromium notices are included with the runtime. Python backend notices remain in _internal.\n\n'+credits.sort().join('\n'),'utf8');
  console.log('Packaged Kestrel:',output);
 }
})().catch(error=>{console.error(error);process.exitCode=1;});
