const {_electron:electron}=require('playwright');
const fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
(async()=>{
 const fixture=process.argv[2],env={...process.env,KESTREL_TEST_USER_DATA:await fs.mkdtemp(path.join(os.tmpdir(),'kestrel-asar-'))};
 delete env.ELECTRON_RUN_AS_NODE;
 const app=await electron.launch({executablePath:env.KESTREL_PACKAGED_EXE,args:[fixture],env});
 const page=await app.firstWindow();
 try{
  const editor=page.locator('.cm-content');
  await editor.waitFor({timeout:90000});
  assert.equal(await page.locator('select[aria-label=View]').inputValue(),'text');
  const first=await editor.innerText();
  assert.ok(first.length>10);
  const ks=page.locator('.tree-entry').filter({hasText:/[.]ks/}).first();
  await ks.click({timeout:15000});
  await page.waitForFunction(original=>{
    const content=document.querySelector('.cm-content')?.innerText;
    return content?.length>10&&content!==original;
  },first);
  assert.equal(await page.locator('select[aria-label=View]').inputValue(),'text');
  console.log('PASS',await ks.innerText(),await app.evaluate(({app})=>app.getVersion()));
 }catch(e){console.log((await page.locator('body').innerText()).slice(-500));throw e;}
 finally{await app.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
