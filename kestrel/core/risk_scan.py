"""Evidence-based, bounded static indicators. Never executes the inspected file."""
from __future__ import annotations
import re
import types

# A match is an indicator of capability or intent, never proof of execution/malice.
RULES = [
 ('startup-folder','Persistence','Startup folder reference',r'(?:start menu[\\/]+programs[\\/]+startup|shell:startup|\\startup\\)', 'high'),
 ('registry-run','Persistence','Registry autorun key',r'currentversion[\\/]+run(?:once)?\b','high'),
 ('scheduled-task','Persistence','Scheduled-task creation',r'\bschtasks(?:\.exe)?\b|register-scheduledtask','high'),
 ('service-create','Persistence','Windows service installation',r'createservice[aw]?|\bsc(?:\.exe)?\s+create\b','high'),
 ('wmi-persistence','Persistence','WMI event subscription',r'__eventfilter|commandlineeventconsumer','high'),
 ('cron','Persistence','Cron configuration',r'/etc/cron|\bcrontab\b','medium'),
 ('launchagent','Persistence','macOS launch agent',r'launchagents|launchdaemons','medium'),
 ('registry-write','System changes','Registry value writing',r'setvalueex|regsetvalue|new-itemproperty','medium'),
 ('download','Network','File download API',r'urldownloadtofile|urlretrieve|downloadfile|invoke-webrequest','medium'),
 ('requests','Network','Python HTTP client',r'\brequests\b|\bhttpx\b|\baiohttp\b','low'),
 ('urlopen','Network','URL opening API',r'\burlopen\b|internetopenurl','low'),
 ('socket','Network','Socket API',r'\bsocket\b|wsastartup|wsaconnect','low'),
 ('upload','Network','Upload or HTTP POST API',r'uploadfile|multipart/form-data|requests\.post','medium'),
 ('webhook','Network','Webhook endpoint',r'discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot','medium'),
 ('ftp','Network','FTP client',r'\bftplib\b|ftpconnect|ftp://','low'),
 ('dns','Network','DNS resolution API',r'getaddrinfo|gethostbyname|dnsquery','low'),
 ('proxy','Network','Proxy configuration',r'proxyserver|proxyenable|all_proxy','low'),
 ('tor','Network','Tor service reference',r'\.onion\b|socks5h?://','medium'),
 ('tls-disable','Network','TLS verification disabled',r'verify\s*=\s*false|cert_none|unverified_context','medium'),
 ('pip-install','Installation','Python package installation command',r'pip(?:3)?(?:\.exe)?\s+install|["\x27]pip["\x27].{0,20}["\x27]install','medium'),
 ('installer','Installation','Installer command',r'msiexec|winget\s+install|choco\s+install','medium'),
 ('process-spawn','Execution','Process launch API',r'\bsubprocess\b|createprocess|shellexecute|winexec|os\.system','medium'),
 ('powershell','Execution','PowerShell reference',r'powershell(?:\.exe)?|pwsh(?:\.exe)?','medium'),
 ('encoded-command','Execution','Encoded PowerShell command',r'-enc(?:odedcommand)?\s+[a-z0-9+/=]{12,}','high'),
 ('cmd','Execution','Command shell reference',r'cmd\.exe|/bin/(?:ba)?sh','low'),
 ('eval','Execution','Dynamic evaluation API',r'\beval\b|\bexec\b','medium'),
 ('script-host','Execution','Windows script host',r'wscript|cscript|mshta','medium'),
 ('rundll','Execution','DLL proxy execution utility',r'rundll32|regsvr32','medium'),
 ('remote-thread','Injection','Remote-thread API',r'createremotethread|ntcreatethreadex','high'),
 ('write-memory','Injection','Remote process memory write',r'writeprocessmemory|ntwritevirtualmemory','high'),
 ('virtual-alloc','Memory','Executable-memory allocation API',r'virtualalloc(?:ex)?|ntallocatevirtualmemory','medium'),
 ('virtual-protect','Memory','Memory protection change API',r'virtualprotect|ntprotectvirtualmemory','medium'),
 ('open-process','Memory','Process-handle access',r'openprocess|ntopenprocess','medium'),
 ('process-read','Memory','Process memory reading',r'readprocessmemory|ntreadvirtualmemory','medium'),
 ('key-state','Input capture','Keyboard state API',r'getasynckeystate|getkeystate','medium'),
 ('keyboard-hook','Input capture','Keyboard or mouse hook API',r'setwindowshookex|\bpynput\b|keyboard\.hook','medium'),
 ('clipboard','Input capture','Clipboard access',r'getclipboarddata|\bpyperclip\b|openclipboard','low'),
 ('screenshot','Capture','Screen capture API',r'imagegrab|\bmss\b|bitblt|pyautogui\.screenshot','medium'),
 ('camera','Capture','Camera capture API',r'videocapture|avicap32','medium'),
 ('microphone','Capture','Audio capture API',r'\bpyaudio\b|waveinopen|sounddevice\.rec','medium'),
 ('browser-login','Credentials','Browser login database',r'login data|logins\.json','high'),
 ('browser-cookie','Credentials','Browser cookie store',r'network[\\/]+cookies|cookies\.sqlite','medium'),
 ('dpapi','Credentials','Windows protected-data decryption',r'cryptunprotectdata|win32crypt','medium'),
 ('credential-api','Credentials','Credential store access',r'credread|credenumerate|vaultenumerate','high'),
 ('lsass','Credentials','LSASS process reference',r'\blsass(?:\.exe)?\b','high'),
 ('wallet','Sensitive files','Wallet storage reference',r'wallet\.dat|electrum[\\/]+wallets|metamask','medium'),
 ('ssh','Sensitive files','SSH private-key reference',r'id_rsa|id_ed25519|\.ssh[\\/]','medium'),
 ('env','Sensitive files','Environment or dotenv access',r'\.env\b|\bgetenv\b|\benviron\b','low'),
 ('defender','Defense changes','Antivirus exclusion command',r'add-mppreference|disable-realtimemonitoring|exclusionpath','high'),
 ('firewall','Defense changes','Firewall modification command',r'netsh.{0,40}(?:firewall|advfirewall)|set-netfirewall','high'),
 ('logs-clear','Defense changes','Event-log clearing',r'wevtutil\s+cl|cleareventlog','high'),
 ('debugger','Evasion','Debugger detection API',r'isdebuggerpresent|checkremotedebuggerpresent','medium'),
 ('vm','Evasion','Virtual-machine product reference',r'vmware|virtualbox|vboxguest|qemu','low'),
 ('sleep','Evasion','Delay API (common in benign code)',r'\bsleep\b|waitforsingleobject','low'),
 ('pyarmor','Obfuscation','PyArmor protection wrapper',r'__pyarmor__|pyarmor_runtime_','medium'),
 ('base64','Obfuscation','Base64 decoding API',r'b64decode|frombase64string|atob\b','low'),
 ('marshal','Obfuscation','Serialized Python code loader',r'\bmarshal\b','low'),
 ('compression','Obfuscation','Compression API',r'\bzlib\b|\blzma\b|gzip\.decompress','low'),
 ('crypto','Cryptography','Encryption library reference',r'\bfernet\b|cryptography|crypto\.cipher|bcryptencrypt','low'),
 ('file-delete','Filesystem','File deletion API',r'\bunlink\b|\brmtree\b|deletefile[aw]?|remove-item','low'),
 ('recursive-files','Filesystem','Recursive file enumeration',r'os\.walk|\brglob\b|findfirstfile','low'),
 ('shadow-delete','Destructive command','Shadow-copy deletion command',r'vssadmin.{0,40}delete|wmic.{0,40}shadowcopy.{0,20}delete','high'),
 ('boot-change','System changes','Boot configuration change',r'bcdedit|bootstatuspolicy','high'),
 ('shutdown','System changes','Shutdown or reboot API',r'exitwindowsex|shutdown\.exe|initiat.*shutdown','medium'),
 ('admin','Privileges','Elevation request',r'requireadministrator|runas|isuseranadmin','medium'),
 ('token','Privileges','Privilege/token adjustment API',r'adjusttokenprivileges|duplicatetokenex','high'),
]
COMPILED=[(key,category,title,re.compile(pattern,re.I),severity) for key,category,title,pattern,severity in RULES]


def _code_text(code):
    out=[]
    pending=[code]
    while pending:
        item=pending.pop()
        if not isinstance(item,types.CodeType):continue
        out.extend(item.co_names)
        for value in item.co_consts:
            if isinstance(value,types.CodeType):pending.append(value)
            elif isinstance(value,str):out.append(value[:8192])
            elif isinstance(value,bytes):out.append(value[:8192].decode('utf-8',errors='replace'))
    return '\n'.join(out)


def scan(result, *, max_bytes=64*1024*1024, max_findings=150, include_dependencies=False):
    if not 8*1024*1024<=max_bytes<=256*1024*1024:raise ValueError('Scan budget must be 8–256 MiB.')
    if not 20<=max_findings<=1000:raise ValueError('Finding limit must be 20–1000.')
    findings=[];used=0;coverage=[];omitted=0
    priority={'entrypoint':0,'user':1,'resource':2,'native':3,'third_party':4,'stdlib':5}
    ordered=sorted(result.entries,key=lambda e:priority.get(getattr(e.kind,'value',e.kind),6))
    for entry in ordered:
        kind=getattr(entry.kind,'value',entry.kind)
        if kind in ('stdlib','third_party') and not include_dependencies:
            coverage.append({'module':entry.name,'status':'dependency skipped'});continue
        if entry.container in ('pyarmor-original','pyarmor-analysis'):continue
        data=entry.payload or b'';available=max(0,max_bytes-used);chunk=data[:available];used+=len(chunk)
        protection=entry.evidence.get('pyarmor',{})
        incomplete=len(chunk)<len(data) or bool(protection.get('partial'))
        coverage.append({'module':entry.name,'status':'partial' if incomplete else 'static bytes scanned','bytes':len(chunk),'protector':'PyArmor' if protection else None})
        # Match both raw strings and UTF-16LE strings, plus decoded Python names/constants.
        channels=[('raw bytes',chunk.decode('latin1'))]
        wide=[m.group().decode('utf-16le') for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}',chunk)]
        if wide:channels.append(('UTF-16 strings','\n'.join(wide)))
        semantic=(entry.source or '')[:available]
        if entry.code is not None:semantic+='\n'+_code_text(entry.code)[:max(0,available-len(semantic))]
        if protection:semantic+='\n__pyarmor__'
        if semantic:channels.append(('decoded names / constants',semantic))
        for key,category,title,pattern,severity in COMPILED:
            hit=next(((channel,text,match) for channel,text in channels if (match:=pattern.search(text))),None)
            if hit:
                channel,text,match=hit
                record={'id':key,'category':category,'title':title,'severity':severity,'confidence':'indicator','module':entry.name,'container':entry.container,'evidence':text[max(0,match.start()-50):match.end()+80].replace('\x00',' ')[:250],'location':{'channel':channel,'offset':match.start(),'offset_kind':'module byte offset' if channel=='raw bytes' else 'text index'},'meaning':'Static reference; presence alone does not prove this behavior executes.'}
                if len(findings)<max_findings:findings.append(record)
                else:omitted+=1
    partial=any(c['status']!='static bytes scanned' for c in coverage)
    return {'mode':'static; target never executed','rule_count':len(RULES),'verdict':'indicators found' if findings else 'no indicators found in inspected data','not_a_safety_verdict':True,'limitations':['No runtime behavior was observed. Benign programs use many of these APIs.','Encrypted or dynamically generated behavior may remain invisible; no clean/safe verdict is issued.'],'partial':partial,'bytes_scanned':used,'findings':findings,'findings_omitted':omitted,'coverage':coverage}
