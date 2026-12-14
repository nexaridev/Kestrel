"""Prepare independently licensed network tools, preserving licenses and source archives."""
import concurrent.futures,hashlib,json,sys,urllib.request,zipfile,shutil,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
DEST=ROOT/'tools/network'
SOURCES={
 'python':('https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip',''),
 'subfinder':('https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_windows_amd64.zip','a3fd612928d591fb31c1e59a2e06055e364421ba32251e553073f5673a2d3103'),
 'naabu':('https://github.com/projectdiscovery/naabu/releases/download/v2.8.0/naabu_2.8.0_windows_amd64.zip','ac93f42a05882be3c15dd19e367cd0776ca083af5f9ba1777b0b34c225207ef3'),
 'sqlmap':('https://codeload.github.com/sqlmapproject/sqlmap/zip/bbc44df9086f7e08a662e717e07a4c4d2df4acb6',''),
 'xsstrike':('https://codeload.github.com/s0md3v/XSStrike/zip/ab27955d367432f944d8f29897e09c15356e76f7',''),
}
def download(pair):
 name,(url,expected)=pair
 cache=ROOT/'build/network-downloads';cache.mkdir(parents=True,exist_ok=True)
 archive=cache/(name+'.zip')
 if not archive.exists():
  with urllib.request.urlopen(url,timeout=90) as source,archive.with_suffix('.part').open('wb') as out:shutil.copyfileobj(source,out)
  archive.with_suffix('.part').replace(archive)
 sha=hashlib.sha256(archive.read_bytes()).hexdigest()
 lock=ROOT/'scripts/network-tools.lock.json'
 pins=json.loads(lock.read_text()) if lock.exists() else {}
 pin=expected or pins.get(name,{}).get('sha256')
 if pin and sha!=pin:raise ValueError(name+' checksum mismatch')
 target=DEST/name
 entry={'python':'python.exe','sqlmap':'sqlmap.py','xsstrike':'xsstrike.py','subfinder':'subfinder.exe','naabu':'naabu.exe'}[name]
 if (target/entry).is_file():return name,{'url':url,'sha256':sha}
 target.mkdir(parents=True,exist_ok=True)
 with zipfile.ZipFile(archive) as z:
  for i in z.infolist():
   p=Path(i.filename)
   if p.is_absolute() or '..' in p.parts or ':' in i.filename or (i.external_attr>>16)&0o170000==0o120000:raise ValueError('Unsafe archive')
  z.extractall(target)
 if name in ('sqlmap','xsstrike'):
  child=next(p for p in target.iterdir() if p.is_dir())
  for p in child.iterdir():shutil.move(str(p),str(target/p.name))
  child.rmdir()
 print(name,sha,flush=True)
 return name,{'url':url,'sha256':sha}
if __name__=='__main__':
 DEST.mkdir(parents=True,exist_ok=True)
 (DEST/'dbhound').mkdir(exist_ok=True)
 shutil.copyfile(ROOT/'kestrel/network_tools/dbhound2.py',DEST/'dbhound/dbhound2.py')
 shutil.copyfile(ROOT/'kestrel/network_tools/run.py',DEST/'run.py')
 shutil.copyfile(ROOT/'kestrel/network_tools/console_entry.py',DEST/'console_entry.py')
 pins=dict(concurrent.futures.ThreadPoolExecutor(5).map(download,SOURCES.items()))
 (ROOT/'scripts/network-tools.lock.json').write_text(json.dumps(pins,indent=2))
 pth=DEST/'python/python312._pth'
 pth.write_text('python312.zip\n.\n../site-packages\nimport site\n')
 subprocess.run([sys.executable,'-m','pip','install','--target',str(DEST/'site-packages'),'requests==2.32.5','fuzzywuzzy==0.18.0','tld==0.13.1'],check=True)
