const {_electron: electron} = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

(async () => {
  assert.ok(process.env.KESTREL_PACKAGED_EXE && process.env.KESTREL_RECOVERY_SAMPLE);
  const user = await fs.mkdtemp(path.join(os.tmpdir(), 'kestrel-recovery-'));
  const env = {...process.env, KESTREL_TEST_USER_DATA: user};
  delete env.ELECTRON_RUN_AS_NODE;
  // The sample is an argument to Kestrel's static inspector, never launched.
  const app = await electron.launch({executablePath: process.env.KESTREL_PACKAGED_EXE,
    args: [process.env.KESTREL_RECOVERY_SAMPLE], env});
  try {
    const page = await app.firstWindow();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.locator('.cm-content').waitFor({timeout: 90000});
    const text = await page.locator('.cm-content').innerText();
    assert.match(text, /Verified scopes: 14\/14/);
    assert.doesNotMatch(text, /INCOMPLETE|NotImplementedError/);
    assert.deepEqual(errors, []);
    await page.screenshot({path: path.resolve(__dirname, '../../validation/meme-recovery-gui.png')});
    console.log('PASS: packaged GUI shows 14/14 verified scopes for the static sample.');
  } finally {
    await app.close();
    await fs.rm(user, {recursive: true, force: true});
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
