const {_electron: electron}=require('playwright');
const fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
(async()=>{
 const root=path.resolve(__dirname,'../..'),fixture=path.join(root,'validation/ide-search.pyc');
 const user=await fs.mkdtemp(path.join(os.tmpdir(),'kestrel-compare-'));
 const env={...process.env,KESTREL_TEST_USER_DATA:user};delete env.ELECTRON_RUN_AS_NODE;
 let app,page;
 const start=async()=>{app=await electron.launch({executablePath:process.env.KESTREL_PACKAGED_EXE,args:[fixture],env});page=await app.firstWindow();await page.locator('.cm-content').waitFor({timeout:60000});};
 const saved=async()=>page.evaluate(async target=>{const file=await window.kestrel.request('open',{path:target});return window.kestrel.request('analysis-project',{id:file.id,action:'load'});},fixture);
 try{
  await start();const original=await page.locator('.cm-content').innerText();
  await page.locator('.cm-content').click();await page.keyboard.press('Control+a');await page.keyboard.insertText(original+'\n# comparison-marker\n');
  await page.getByRole('button',{name:'Compare edits',exact:true}).click();
  await page.getByRole('button',{name:'Apply changes',exact:true}).click();
  await page.waitForFunction(()=>document.querySelector('.cm-content')?.textContent?.includes('comparison-marker'));
  assert.ok((await saved()).state?.sources?.some(s=>s.body.includes('comparison-marker')));
  await fs.writeFile(path.join(root,'validation/compare-before-restart.json'),JSON.stringify(await saved(),null,2));
  const profile=await app.evaluate(({app})=>app.getPath('userData'));const files={};for(const f of await fs.readdir(profile))if(f.startsWith('analysis-'))files[f]=await fs.readFile(path.join(profile,f),'utf8');await fs.writeFile(path.join(root,'validation/compare-files-before.json'),JSON.stringify({profile,files},null,2));
  await app.close();await start();
  await page.waitForFunction(()=>document.querySelector('.cm-content')?.textContent?.includes('comparison-marker'),null,{timeout:15000});
  await page.getByRole('button',{name:'Compare edits',exact:true}).click();await page.getByRole('button',{name:'Deny changes',exact:true}).click();
  await page.waitForFunction(()=>!document.querySelector('.cm-content')?.textContent?.includes('comparison-marker'));
  assert.ok((await saved()).state?.sources?.every(s=>!s.body.includes('comparison-marker')));
  await app.close();await start();assert.doesNotMatch(await page.locator('.cm-content').innerText(),/comparison-marker/);
  console.log('PASS: Apply keeps edits across restart; Deny restores recovery across restart.');
 }catch(e){await fs.writeFile(path.join(root,'validation/compare-actions-debug.txt'),await page.locator('body').innerText());throw e;}
 finally{if(app)await app.close();await fs.rm(user,{recursive:true,force:true});}
})().catch(e=>{console.error(e);process.exitCode=1;});
