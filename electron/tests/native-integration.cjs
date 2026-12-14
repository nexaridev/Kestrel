const {_electron:electron}=require('playwright');
const fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
(async()=>{
 const root=path.resolve(__dirname,'../..'),fixture=path.join(root,'validation/language-backends/fixture.exe');
 const profile=await fs.mkdtemp(path.join(os.tmpdir(),'kestrel-native-test-'));
 const env={...process.env,KESTREL_TEST_USER_DATA:profile};delete env.ELECTRON_RUN_AS_NODE;
 let app,page;
 try{
  app=await electron.launch({executablePath:process.env.KESTREL_PACKAGED_EXE,args:[fixture],env});
  page=await app.firstWindow();page.setDefaultTimeout(60000);
  await page.locator(".tree-entry").first().waitFor();
  await page.getByRole('button',{name:'Analyze',exact:true}).click();
  await page.locator('.tools-form select').selectOption('ghidra');
  await page.getByRole('button',{name:'Run tool',exact:true}).click();
  await page.waitForFunction(()=>document.querySelector('body').textContent.includes('"backend": "Ghidra"'),null,{timeout:180000});
  await page.getByRole('button',{name:'Explorer',exact:true}).click();
  await page.locator('.tree-entry').filter({hasText:'estimate @'}).click();
  await page.locator('.cm-content').waitFor();
  await page.waitForFunction(()=>document.querySelector('.cm-content')?.textContent?.includes('int estimate'),null,{timeout:180000});
  assert.match(await page.locator('.cm-content').innerText(),/if.*param_1/);
  const r=await page.evaluate(async input=>{const f=await window.kestrel.request('open',{path:input});return window.kestrel.request('tool',{id:f.id,name:'cli',value:JSON.stringify({command:'decompile',args:['@file','--module','module-return-fixture','--container','pyc']})});},path.join(root,'validation/module-return-fixture.pyc'));
  assert.equal(r.complete,true);assert.doesNotMatch(r.source,/outside function/);
  const raw=path.join(root,'validation/root-pass/raw-x64.bin');
  const opened=await page.evaluate(async file=>window.kestrel.request('open',{path:file}),raw);
  const recovered=await page.evaluate(async file=>window.kestrel.request('tool',{id:file.id,name:'ghidra',module:'Raw binary',container:'bin',options:{target:'entry',processor:'x86:LE:64:default',baseAddress:'0x1000'}}),opened);
  assert.equal(recovered.backend,'Ghidra');assert.equal(recovered.functions,1);
  const inspection=await page.evaluate(async file=>window.kestrel.request('inspect',{id:file.id}),opened);
  const entry=inspection.entries.find(e=>e.container==='native-code');assert.ok(entry);
  const view=await page.evaluate(async ({file,entry})=>window.kestrel.request('view',{id:file.id,module:entry.name,container:entry.container,mode:'pseudocode'}),{file:opened,entry});
  assert.match(view.text,/return 0x2a/);
  assert.equal(view.executed,false);
  await page.screenshot({path:path.join(root,'validation/module-native-gui.png')});
  console.log('PASS: packaged GUI Ghidra -> C pseudocode; selected raw resource -> Ghidra -> C; module try/except verified.');
 }catch(e){if(page)await fs.writeFile(path.join(root,'validation/module-native-gui-debug.txt'),await page.locator('body').innerText());throw e;}finally{if(app)await app.close();await fs.rm(profile,{recursive:true,force:true});}
})().catch(e=>{console.error(e);process.exitCode=1;});
