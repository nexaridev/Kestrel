const {_electron:electron}=require('playwright');
const fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
(async()=>{
 const root=path.resolve(__dirname,'../..'),temp=await fs.mkdtemp(path.join(os.tmpdir(),'kestrel-stale-')),fixture=path.join(temp,'sample.pyc'),profile=path.join(temp,'profile');
 const env={...process.env,KESTREL_TEST_USER_DATA:profile};delete env.ELECTRON_RUN_AS_NODE;let app,page;
 const write=source=>{const r=spawnSync(path.join(root,'.venv/Scripts/python.exe'),['-c',"import sys,marshal,importlib.util;from pathlib import Path;Path(sys.argv[1]).write_bytes(importlib.util.MAGIC_NUMBER+bytes(12)+marshal.dumps(compile(sys.argv[2],'sample.py','exec')))",fixture,source],{encoding:'utf8'});assert.equal(r.status,0,r.stderr);};
 const start=async()=>{app=await electron.launch({executablePath:process.env.KESTREL_PACKAGED_EXE,args:[fixture],env});page=await app.firstWindow();await page.locator('.cm-content').waitFor({timeout:60000});};
 const request=async(action,state)=>page.evaluate(async ({file,action,state})=>{const f=await window.kestrel.request('open',{path:file});return window.kestrel.request('analysis-project',{id:f.id,action,state});},{file:fixture,action,state});
 try{
  write('value=1');await start();await request('save',{annotations:[],sources:[{name:'sample',container:'pyc',mode:'approx',body:'value=1 # OLD_BUFFER'}]});await app.close();app=null;
  write('value=2');await start();await page.waitForFunction(()=>document.querySelector('.cm-content')?.textContent?.includes('value = 2'));
  assert.doesNotMatch(await page.locator('.cm-content').innerText(),/OLD_BUFFER/);assert.doesNotMatch(await page.locator('body').innerText(),/Could not inspect file/);
  const names=await fs.readdir(profile),archived=names.filter(n=>n.includes('.stale-'));assert.equal(archived.length,1);
  const saved=JSON.parse(await fs.readFile(path.join(profile,archived[0]),'utf8'));assert.ok(saved.state.sources[0].body.includes('OLD_BUFFER'));
  const verify=spawnSync(path.join(root,'.venv/Scripts/python.exe'),['-m','kestrel.cli','project','read',path.join(profile,archived[0])],{encoding:'utf8',cwd:root});assert.notEqual(verify.status,0);assert.match(verify.stdout,/hash differs/);
  // Save/load after the fresh session still works.
  await request('save',{annotations:[],sources:[]});await app.close();app=null;
  const record=(await fs.readdir(profile)).find(n=>/^analysis-[a-f0-9]+\.json$/.test(n));assert.ok(record);await fs.writeFile(path.join(profile,record),'{invalid JSON');
  await start();await page.waitForFunction(()=>document.querySelector('.cm-content')?.textContent?.includes('value = 2'));
  await page.waitForFunction(()=>document.body.textContent.includes('automatic analysis saving is paused'));
  await new Promise(resolve=>setTimeout(resolve,1500));assert.equal(await fs.readFile(path.join(profile,record),'utf8'),'{invalid JSON');
  await page.screenshot({path:path.join(root,'validation/hash-session.png')});
  console.log('PASS: changed input opens, stale edits archived, strict hash validation retained; corrupt cache does not block inspection or get overwritten.');
 }finally{if(app)await app.close();await fs.rm(temp,{recursive:true,force:true});}
})().catch(e=>{console.error(e);process.exitCode=1;});
