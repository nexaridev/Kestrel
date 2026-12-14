"""Native-console bootstrap. Target arguments are passed without a shell."""
import ctypes,json,subprocess,sys,os,shlex
from pathlib import Path
config=json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
ctypes.windll.kernel32.SetConsoleTitleW('Kestrel / '+config['tool'])
colour={'Cyan':11,'Green':10}.get(config.get('colour'))
if colour:ctypes.windll.kernel32.SetConsoleTextAttribute(ctypes.windll.kernel32.GetStdHandle(-11),colour)
os.environ['KESTREL_HOUND_HOME']=config['directory']
try:
    result=subprocess.run(config['command'],cwd=config['directory'],env=None,shell=False)
    print('\nExit code:',result.returncode)
except (OSError,KeyboardInterrupt) as exc:
    print('\n',exc)
if config.get('keepOpen',True):
    print('\nEnter tool arguments, or press Enter to close. Shell operators are not supported.')
    while True:
        try:
            line=input(config['tool']+'> ').strip()
            if not line:break
            args=[v[1:-1] if len(v)>1 and v[0]==v[-1] and v[0] in ('"', "'") else v for v in shlex.split(line,posix=False)]
            subprocess.run(config['prefix']+args,cwd=config['directory'],shell=False)
        except (EOFError,KeyboardInterrupt):break
        except (OSError,ValueError) as exc:print(exc)
