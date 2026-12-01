"""Windows Sandbox session preparation and bounded telemetry summaries."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import uuid
from xml.etree import ElementTree as ET


def available():
    return os.name == 'nt' and (Path(os.environ.get('WINDIR','C:/Windows')) / 'System32/WindowsSandbox.exe').is_file()


def prepare(sample: Path, parent: Path, duration: int = 30) -> Path:
    sample = sample.resolve(strict=True)
    if sample.suffix.lower() != '.exe' or not sample.is_file():
        raise ValueError('Select a Windows .exe file')
    if not 10 <= duration <= 120:
        raise ValueError('Observation duration must be 10–120 seconds')
    if sample.stat().st_size > 256 << 20:
        raise ValueError('Sample exceeds the 256 MiB session limit')
    session = parent.resolve() / uuid.uuid4().hex
    incoming = session / 'input'
    outgoing = session / 'output'
    incoming.mkdir(parents=True)
    outgoing.mkdir()
    shutil.copyfile(sample,incoming / 'sample.exe')
    digest = hashlib.sha256((incoming / 'sample.exe').read_bytes()).hexdigest()
    (incoming / 'session.json').write_text(json.dumps({'sha256':digest,'duration':duration}),encoding='utf-8')
    shutil.copyfile(Path(__file__).resolve().parents[1] / 'sandbox_guest.ps1',incoming / 'monitor.ps1')
    config = ET.Element('Configuration')
    for name in ('Networking','ClipboardRedirection','vGPU','AudioInput','VideoInput','PrinterRedirection'):
        ET.SubElement(config,name).text='Disable'
    ET.SubElement(config,'ProtectedClient').text='Enable'
    ET.SubElement(config,'MemoryInMB').text='4096'
    mappings = ET.SubElement(config,'MappedFolders')
    for host,guest,readonly in [(incoming,'C:\\KestrelInput','true'),(outgoing,'C:\\KestrelOutput','false')]:
        mapping=ET.SubElement(mappings,'MappedFolder')
        ET.SubElement(mapping,'HostFolder').text=str(host)
        ET.SubElement(mapping,'SandboxFolder').text=guest.replace('\\\\','\\')
        ET.SubElement(mapping,'ReadOnly').text=readonly
    logon=ET.SubElement(config,'LogonCommand')
    ET.SubElement(logon,'Command').text='powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\KestrelInput\\monitor.ps1'.replace('\\\\','\\')
    target=session / 'session.wsb'
    ET.ElementTree(config).write(target,encoding='utf-8',xml_declaration=True)
    return target


def summarize(path: Path) -> dict:
    with path.open('rb') as stream:
        data=stream.read((2 << 20)+1)
    if len(data)>2 << 20:
        raise ValueError('Report exceeds the 2 MiB import limit')
    report=json.loads(data.decode('utf-8-sig'))
    if report.get('schema') != 1:
        raise ValueError('Unsupported sandbox report schema')
    files=report.get('file_events',[])
    audits=report.get('audit_events',[])
    if not isinstance(files,list) or not isinstance(audits,list):
        raise ValueError('Invalid event lists')
    findings=[]
    for event in audits[:1000]:
        fields=event.get('fields',{})
        if event.get('id')==4688:
            findings.append('Process created: '+str(fields.get('NewProcessName','unknown')))
        elif event.get('id')==5157:
            findings.append('Connection blocked: '+str(fields.get('Application','unknown'))+' → '+str(fields.get('DestAddress','unknown')))
    return {'sample_sha256':report.get('sample_sha256'), 'file_event_count':len(files),
        'findings':findings,'file_events':files[:2000], 'startup_keys_changed':report.get('startup_keys_before')!=report.get('startup_keys_after'),
        'launch_error':report.get('launch_error'),'monitor_errors':report.get('monitor_errors',[]),
        'limitations':'Guest-wide observations include background activity. Reports may be incomplete or tampered with. No observed activity does not establish that a file is safe.'}
