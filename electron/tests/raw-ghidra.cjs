const {_electron:electron}=require('playwright');
const fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
(async()=>{
 const root=path.resolve(__dirname,'../..'),profile=await fs.mkdtemp(path.join(os.tmpdir(),'kestrel-raw-ui-'));
 const env={...process.env,KESTREL_TEST_USER_DATA:profile};delete env.ELECTRON_RUN_AS_NODE;let app;
 try{
  app=await electron.launch({executablePath:process.env.KESTREL_PACKAGED_EXE,args:[path.join(root,'validation/root-pass/raw-x64.bin')],env});
  const page=await app.firstWindow();page.setDefaultTimeout(180000);
  await page.locator('.tree-entry').filter({hasText:'Raw binary'}).click();
  await page.getByRole('button',{name:'Ghidra',exact:true}).click();
  await page.getByLabel('Ghidra input').selectOption('entry');
  await page.getByLabel('Ghidra processor').fill('x86:LE:64:default');
  await page.getByLabel('Ghidra base address').fill('0x1000');
  await page.getByRole('button',{name:'Run tool',exact:true}).click();
  await page.waitForFunction(()=>document.body.textContent.includes('"backend": "Ghidra"'),null,{timeout:180000});
  await page.getByRole('button',{name:'Explorer',exact:true}).click();
  await page.locator('.tree-entry').filter({hasText:'raw_entry @'}).click();
  await page.waitForFunction(()=>document.querySelector('.cm-content')?.textContent?.includes('return 0x2a'),null,{timeout:180000});
  assert.match(await page.locator('.cm-content').innerText(),/return 0x2a/);
  await page.screenshot({path:path.join(root,'validation/root-pass/raw-ui.png')});
  console.log('PASS: editor Ghidra button -> selected resource -> raw options -> C pseudocode.');
 }finally{if(app)await app.close();await fs.rm(profile,{recursive:true,force:true});}
})().catch(e=>{console.error(e);process.exitCode=1;});
