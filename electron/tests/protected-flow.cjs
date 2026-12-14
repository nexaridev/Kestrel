const {_electron:electron}=require('playwright');
const assert=require('node:assert/strict');const fs=require('node:fs/promises');const path=require('node:path');const os=require('node:os');
(async()=>{const root=path.resolve(__dirname,'../..'),user=await fs.mkdtemp(path.join(os.tmpdir(),'kestrel-flow-'));const env={...process.env,KESTREL_TEST_USER_DATA:user};delete env.ELECTRON_RUN_AS_NODE;
 const app=await electron.launch({executablePath:process.env.KESTREL_PACKAGED_EXE,args:[path.join(root,'dist/pyarmor-demo/PyArmor-Demo.exe')],env});
 try{const page=await app.firstWindow();const errors=[];page.on('pageerror',e=>errors.push(e.message));await page.locator('.cm-content').waitFor({timeout:90000});
 await page.getByRole('button',{name:'Flow',exact:true}).click();const scope=page.getByRole('combobox',{name:'Function scope'});await scope.waitFor({timeout:60000});const options=await scope.locator('option').allTextContents();await scope.selectOption(options.find(s=>/\/main@/.test(s)));
 await page.locator('.react-flow__edge-path').first().waitFor({state:'attached',timeout:60000});
 await page.waitForFunction(()=>!document.querySelector('.flow-options')?.textContent?.includes('Routing paths'));
 assert.ok(await page.locator('.react-flow__edge-path').first().evaluate(path=>path.getTotalLength()>0));
 const collisions=await page.evaluate(()=>{const rects=Array.from(document.querySelectorAll('.react-flow__node')).map(n=>{const values=n.style.transform.match(/translate\(([-\d.]+)px,\s*([-\d.]+)px\)/);return {id:n.dataset.id,x:Number(values[1]),y:Number(values[2]),width:n.clientWidth,height:n.clientHeight};});const collisions=[];for(const edge of document.querySelectorAll('.react-flow__edge-path')){const numbers=edge.getAttribute('d').match(/-?\d+(?:\.\d+)?/g).map(Number);for(let i=2;i<numbers.length;i+=2){const a={x:numbers[i-2],y:numbers[i-1]},b={x:numbers[i],y:numbers[i+1]};for(const r of rects){const hit=a.x===b.x?a.x>r.x+.5&&a.x<r.x+r.width-.5&&Math.max(a.y,b.y)>r.y+.5&&Math.min(a.y,b.y)<r.y+r.height-.5:a.y>r.y+.5&&a.y<r.y+r.height-.5&&Math.max(a.x,b.x)>r.x+.5&&Math.min(a.x,b.x)<r.x+r.width-.5;if(hit)collisions.push({block:r.id,a,b});}}}return collisions;});
 assert.deepEqual(collisions,[]);assert.doesNotMatch(await page.locator('.flow-options').innerText(),/could not|failed/);
 await page.getByRole('button',{name:'Close panel',exact:true}).click();await page.screenshot({path:path.join(root,'validation/ide-protected-flow.png')});
 await page.getByRole('button',{name:'Hide exception paths',exact:true}).click();await page.getByRole('button',{name:'Show exception paths',exact:true}).waitFor();
 assert.deepEqual(errors,[]);console.log('PASS: protected demo main graph; worker routes avoid rendered blocks; exception filter works.');
 }finally{await app.close();await fs.rm(user,{recursive:true,force:true});}
})().catch(e=>{console.error(e);process.exitCode=1;});
