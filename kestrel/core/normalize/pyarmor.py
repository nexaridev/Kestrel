"""Static normalization of verified PyArmor Windows x64 runtime profiles."""
from dataclasses import dataclass
import ast
import re
import struct
from ..pyc import version_from_magic

MAX_INPUT = 8 << 20
SIGNATURE = re.compile(rb"PY[0-9]{6}")

@dataclass(frozen=True)
class Envelope:
    runtime_id: str
    python_version: str
    pyc_magic: bytes
    protection_type: int
    ciphertext_offset: int
    ciphertext_size: int

    def report(self):
        return {'runtime_id': self.runtime_id, 'python_version': self.python_version,
                'pyc_magic': self.pyc_magic.hex(), 'protection_type': self.protection_type,
                'ciphertext_offset': self.ciphertext_offset, 'ciphertext_size': self.ciphertext_size,
                'layout_evidence': 'supplied header layout; bounds checked, decryption verified separately'}

class EnvelopeError(ValueError):
    pass

def parse_envelope(data):
    if len(data) > MAX_INPUT:
        raise EnvelopeError('PyArmor envelope exceeds the 8 MiB inspection budget')
    if len(data) < 52 or SIGNATURE.fullmatch(data[:8]) is None:
        raise EnvelopeError('Missing or truncated PyArmor envelope signature/header')
    major, minor = data[9], data[10]
    magic = data[12:16]
    version = version_from_magic(magic)
    if version == 'Unknown' or version != f'{major}.{minor}':
        raise EnvelopeError('Unknown Python version or inconsistent version/magic; no opcode table selected')
    offset, size = struct.unpack_from('<II', data, 28)
    if offset < 52 or size == 0 or offset > len(data) or size > len(data) - offset:
        raise EnvelopeError('Ciphertext range falls outside the supplied envelope')
    return Envelope(data[2:8].decode('ascii'), version, magic, data[20], offset, size)

class WrongKeyError(ValueError):
    pass

def decrypt_gcm_stream(key, iv, ciphertext):
    # PyArmor stores no GCM tag. update() returns plaintext; finalize() must not
    # be called without a tag. This is unauthenticated decoding, not AESGCM.
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    return Cipher(algorithms.AES(key), modes.GCM(iv)).decryptor().update(ciphertext)

def _apply_edits(data, edits):
    result=[];position=0
    for start,end,replacement in sorted(edits):
        if start<position or not start<=end<=len(data):raise ValueError('Overlapping normalization edits')
        result.extend((data[position:start],replacement));position=end
    result.append(data[position:])
    return b''.join(result)

def _filename_edit(node, original):
    value=node.value
    if not isinstance(value,str) or not value.startswith('<frozen ') or not value.endswith('>'):return None
    encoded=value[8:-1].encode('utf-8','surrogatepass')
    tag=original[node.start]
    if node.kind in 'zZ':
        if len(encoded)>255:raise ValueError('Restored filename exceeds short-string representation')
        replacement=bytes((tag,len(encoded)))+encoded
    elif node.kind in 'uAa':replacement=bytes((tag,))+struct.pack('<I',len(encoded))+encoded
    else:raise ValueError('Unsupported filename marshal encoding')
    return node.start,node.end,replacement

def validate_code_records(codes, version):
    from .opcode_tables import TABLES
    if version not in TABLES:raise ValueError('Unknown Python opcode table: '+version)
    table=TABLES[version];opcodes={value:name for name,value in table['opmap'].items()}
    for code in codes:
        fields=code.fields;raw=fields['code'].value
        if not isinstance(raw,bytes) or len(raw)%2:raise ValueError('Code is not an even-length instruction stream')
        position=0;extended=0
        while position<len(raw):
            op=raw[position];argument=extended|raw[position+1]
            if op not in opcodes:raise ValueError('Unknown opcode in decrypted '+str(fields['qualname'].value)+' at '+str(position))
            name=opcodes[op]
            if name=='LOAD_CONST' and argument>=len(fields['consts'].value):raise ValueError('Decrypted constant index outside code constants')
            caches=table['cache'][op]
            end=position+2+caches*2
            if end>len(raw) or any(raw[position+2:end]):raise ValueError('Malformed inline cache after decrypted opcode '+name)
            extended=(argument<<8) if name=='EXTENDED_ARG' else 0
            position=end

def normalize(data, runtime=None, rkey=None):
    from .marshal_reader import Reader, MarshalError
    from .pyarmor_runtime import extract_key, RuntimeErrorProfile
    report={'format':'pyarmor','partial':True,'pyc':None,'still_encrypted_functions':None,
            'function_inventory':'unavailable before decryption','opaque_calls':['__pyarmor_enter_*','__pyarmor_exit_*','__pyarmor_leave_*'],
            'input_executed':False,'route':'unsupported','validation_dword_matches':False,
            'authentication':'GCM tag absent; structural verification only'}
    try:
        envelope=parse_envelope(data)
        report['envelope']=envelope.report()
        if envelope.protection_type==9:
            return {**report,'route':'native','unsupported_reason':'Protection type 9: native BCC/JIT decoding is unsupported.'}
        if runtime is None:
            return {**report,'unsupported_reason':'Matching runtime binary is required for static key extraction.'}
        key,evidence=extract_key(runtime,envelope.runtime_id)
        report['runtime_evidence']=evidence
        iv=data[36:40]+data[44:52]
        plaintext=decrypt_gcm_stream(key,iv,data[envelope.ciphertext_offset:envelope.ciphertext_offset+envelope.ciphertext_size])
        if len(plaintext)<32 or plaintext[12:16]!=data[36:40]:
            raise WrongKeyError('Wrong key/runtime: inner validation dword does not match the envelope.')
        report.update(validation_dword_matches=True,validation_dword=plaintext[12:16].hex())
        # Observed generated profiles encode a nonzero native/JIT payload offset
        # at +4. Never send this mixed native stream to the bytecode reader.
        if struct.unpack_from('<I',plaintext,4)[0]:
            return {**report,'route':'native','unsupported_reason':'JIT/native payload is present; native decoding is unsupported.'}
        if data[38]&8:
            if rkey is None:return {**report,'unsupported_reason':'Outer-key profile requires a .rkey file.'}
            if len(rkey)>1<<20 or len(rkey)<64 or rkey[:4]!=bytes.fromhex('8b722d6f') or struct.unpack_from('<I',rkey,8)[0]!=len(rkey):
                raise ValueError('Invalid outer .rkey container')
            if rkey[12:30]!=b'pyarmor-vax-'+envelope.runtime_id.encode():raise WrongKeyError('Outer key runtime ID mismatch')
            rsa_offset=64+struct.unpack_from('<I',rkey,48)[0];rsa_size=struct.unpack_from('<I',rkey,52)[0]
            expected_rsa=runtime[evidence['rsa_offset']:evidence['rsa_offset']+evidence['rsa_size']]
            if rsa_size!=len(expected_rsa) or rkey[rsa_offset:rsa_offset+rsa_size]!=expected_rsa:
                raise WrongKeyError('Outer key RSA identity does not match the runtime')
            report['outer_key']={'sha256':__import__('hashlib').sha256(rkey).hexdigest(),'coverage':'Container, runtime ID and RSA identity checked; signature authorization, expiry and device binding are not executed.'}
        offset=struct.unpack_from('<I',plaintext,0)[0];size=struct.unpack_from('<I',plaintext,8)[0]
        if offset!=32 or size!=len(plaintext)-offset:raise ValueError('Unsupported decrypted container boundaries')
        body=plaintext[offset:];reader=Reader(body,envelope.python_version,pyarmor=True);reader.parse()
        edits=[(a,b,b'') for a,b in reader.trailers];filenames=set();functions=[];remaining=[]
        for code in reader.codes:
            fields=code.fields;name=fields['qualname'].value;original=fields['code'];constants=fields['consts'].value
            entry={'function':name,'status':'plaintext','encrypted':False}
            try:
                indexes=[i for i,c in enumerate(constants) if isinstance(c.value,str) and c.value.startswith('__pyarmor_enter_')]
                if len(indexes)!=1:raise ValueError('Expected one enter metadata constant')
                index=indexes[0]
                if index+1>=len(constants) or constants[index+1].kind!='s':raise ValueError('Enter metadata is not a byte string')
                metadata=constants[index+1].value
                if len(metadata)!=20:raise ValueError('Unsupported per-code metadata record length')
                flags=metadata[8];iv_start=metadata[9];start=metadata[11];length=struct.unpack_from('<I',metadata,12)[0]
                raw=original.value
                if flags&7:
                    if start+length>len(raw) or not length:raise ValueError('Per-code ciphertext exceeds code bytes')
                    # flags bit 1 selects the IV embedded in the enter preamble;
                    # otherwise the IV follows the encrypted segment. Both were
                    # validated against the original fixture instruction stream.
                    nonce_start=iv_start if flags&2 else start+length
                    nonce=raw[nonce_start:nonce_start+12]
                    if len(nonce)!=12:raise ValueError('Truncated per-code IV')
                    decrypted=decrypt_gcm_stream(key,nonce,raw[start:start+length])
                    edits.append((original.payload_start+start,original.payload_start+start+length,decrypted))
                    entry.update(status='decrypted',encrypted=True,segment_offset=start,segment_size=length,segment_hex=decrypted.hex(),iv_offset=nonce_start)
                filename=fields['filename']
                if filename.start not in filenames:
                    change=_filename_edit(filename, body)
                    if change:edits.append(change)
                    filenames.add(filename.start)
                # Remove the observed PyArmor marker bit, retain ordinary flags.
                hstart=code.start+1+16;flags_value=struct.unpack_from('<I',body,hstart)[0]
                edits.append((hstart,hstart+4,struct.pack('<I',flags_value&~0x20000000)))
            except ValueError as exc:
                entry.update(status='still_encrypted',unsupported_reason=str(exc));remaining.append(name)
            functions.append(entry)
        report.update(functions=functions,still_encrypted_functions=remaining,function_inventory='parsed recursively')
        if remaining:return {**report,'unsupported_reason':'Some function records remain encrypted; no valid PYC was emitted.'}
        clean=_apply_edits(body,edits)
        checked=Reader(clean,envelope.python_version,pyarmor=False)
        checked.parse()
        validate_code_records(checked.codes,envelope.python_version)
        opaque=[]
        from .opcode_tables import TABLES
        for code in checked.codes:
            raw=code.fields['code'].value;consts=code.fields['consts'].value;position=0;extended=0
            while position<len(raw):
                op=raw[position];argument=extended|raw[position+1]
                if op==TABLES[envelope.python_version]['opmap']['LOAD_CONST']:
                    value=consts[argument].value
                    if isinstance(value,str) and value.startswith(('__pyarmor_enter_','__pyarmor_exit_','__pyarmor_leave_')):
                        opaque.append({'function':code.fields['qualname'].value,'offset':position,'kind':'opaque_protection_call','symbol':value})
                extended=(argument<<8) if op==TABLES[envelope.python_version]['opmap']['EXTENDED_ARG'] else 0
                position+=2+2*TABLES[envelope.python_version]['cache'][op]
        report['opaque_ir']=opaque
        return {**report,'partial':False,'route':'bytecode','pyc':envelope.pyc_magic+bytes(12)+clean,'unsupported_reason':None}
    except WrongKeyError as exc:
        return {**report,'error_kind':'wrong_key','unsupported_reason':str(exc)}
    except (EnvelopeError,RuntimeErrorProfile,MarshalError,ValueError,UnicodeError,struct.error,TypeError,IndexError) as exc:
        return {**report,'error_kind':'unsupported_format','unsupported_reason':str(exc)}

def inspect_candidates(data, runtime=None, rkey=None):
    """Inspect raw envelopes or literal payloads passed to __pyarmor__; no eval."""
    if len(data) > MAX_INPUT:
        return []
    if SIGNATURE.fullmatch(data[:8]):
        return [normalize(data,runtime,rkey)]
    try:
        tree = ast.parse(data.decode('utf-8-sig'))
    except (UnicodeError, SyntaxError, ValueError, RecursionError):
        return []
    results = []
    for node in ast.walk(tree):
        if len(results) >= 32:
            break
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name) or node.func.id != '__pyarmor__':
            continue
        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, bytes) and SIGNATURE.fullmatch(arg.value[:8]):
                results.append({'source_line': node.lineno, **normalize(arg.value,runtime,rkey)})
    return results


def normalize_file(path, runtime_path=None, rkey_path=None):
    """Read only bounded local companions. Never import a protected module."""
    from pathlib import Path
    path=Path(path)
    if path.stat().st_size>MAX_INPUT:return []
    data=path.read_bytes()
    candidates=inspect_candidates(data)
    if not candidates:return []
    ids={item.get('envelope',{}).get('runtime_id') for item in candidates}
    if len(ids)!=1 or None in ids:return candidates
    runtime_id=next(iter(ids))
    runtime_path=Path(runtime_path) if runtime_path else path.parent/('pyarmor_runtime_'+runtime_id)/'pyarmor_runtime.pyd'
    rkey_path=Path(rkey_path) if rkey_path else path.parent/'pyarmor.rkey'
    runtime=runtime_path.read_bytes() if runtime_path.is_file() and runtime_path.stat().st_size<=32<<20 else None
    rkey=rkey_path.read_bytes() if rkey_path.is_file() and rkey_path.stat().st_size<=1<<20 else None
    return inspect_candidates(data,runtime,rkey)

def inspect_file(path):
    from pathlib import Path
    import json
    from ..models import ModuleEntry,Kind,Status
    path=Path(path)
    if path.suffix.lower() not in ('.py','.bin'):return None
    reports=normalize_file(path)
    if not reports:return None
    entries=[];warnings=[];version='Unknown'
    for index,report in enumerate(reports):
        version=report.get('envelope',{}).get('python_version',version)
        pyc=report.get('pyc')
        if pyc is not None:
            entries.append(ModuleEntry(path.stem+(f'_{index}' if index else ''),Kind.ENTRYPOINT,'pyarmor',payload=pyc[16:],pyc_magic=pyc[:4],size=len(pyc),status=Status.BYTECODE_ONLY,python_version=version,origin_path=str(path.resolve()),evidence={'normalization':{'opaque_ir':report.get('opaque_ir',[]),'validation_dword_matches':True}},notes='Static normalization; opaque enter/exit calls are retained. Not executed.'))
        else:
            warnings.append(report.get('unsupported_reason','PyArmor normalization incomplete'))
        serial={key:value for key,value in report.items() if key!='pyc'}
        for function in serial.get('functions',[]):function.pop('segment_hex',None)
        payload=json.dumps(serial,ensure_ascii=False,indent=2).encode('utf-8')
        entries.append(ModuleEntry(f'PyArmor normalization {index+1}.json',Kind.RESOURCE,'pyarmor',payload=payload,size=len(payload),content_type='metadata',status=Status.EXTRACTED))
    return 'PyArmor Python',entries,warnings,{'Detected Python':version,'Normalization':'partial' if warnings else 'decoded; protection calls remain opaque','Execution':'Input and runtime not executed'}
