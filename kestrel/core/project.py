"""JSON analysis state bound to the original input hash."""
import hashlib
import json
from pathlib import Path


def fingerprint(path):
    digest=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda:stream.read(1 << 20),b''):
            digest.update(chunk)
    return digest.hexdigest()


def save(path, binary, state):
    document={'schema':1,'input':str(Path(binary).resolve()),'sha256':fingerprint(binary),'state':state}
    encoded=json.dumps(document,ensure_ascii=False,indent=2)
    if len(encoded.encode('utf-8'))>16 << 20:
        raise ValueError('Analysis project exceeds 16 MiB')
    Path(path).write_text(encoded,encoding='utf-8')


def load(path):
    with Path(path).open('rb') as stream:
        raw=stream.read((16 << 20)+1)
    if len(raw)>16 << 20:
        raise ValueError('Analysis project exceeds 16 MiB')
    data=json.loads(raw.decode('utf-8-sig'))
    if not isinstance(data,dict) or data.get('schema')!=1 or not isinstance(data.get('state'),dict):
        raise ValueError('Invalid analysis project')
    binary=Path(data['input'])
    if fingerprint(binary)!=data.get('sha256'):
        raise ValueError('The input hash differs from this analysis project')
    state=data['state']
    for name in ('annotations','bookmarks','tabs','sources'):
        records=state.get(name,[])
        if not isinstance(records,list) or len(records)>10000 or any(not isinstance(row,dict) for row in records):
            raise ValueError('Invalid project records')
        if any(not isinstance(row.get('container'),str) or not isinstance(row.get('name'),str) for row in records):
            raise ValueError('Invalid project entry identity')
    return data
