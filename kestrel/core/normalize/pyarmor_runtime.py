"""Static extraction for the observed Windows x64 GCC PyArmor MD5 profile.

Only documented instruction/data anchors from locally generated runtimes are
accepted. No loading of runtime libraries, signatures by filename, or execution.
"""
from functools import lru_cache
import hashlib
import re
import struct
import pefile
import capstone

class RuntimeErrorProfile(ValueError):pass

def _u32(data,offset):
    if offset<0 or offset+4>len(data):raise RuntimeErrorProfile('Runtime field outside file')
    return struct.unpack_from('<I',data,offset)[0]

def _span(data,offset,size):
    if offset<0 or size<0 or offset+size>len(data):raise RuntimeErrorProfile('Runtime key material outside file')
    return data[offset:offset+size]

@lru_cache(maxsize=16)
def _extract(digest, data, runtime_id):
    if hashlib.sha256(data).hexdigest()!=digest:raise RuntimeErrorProfile('Runtime hash mismatch')
    try:pe=pefile.PE(data=data,fast_load=True)
    except pefile.PEFormatError as exc:raise RuntimeErrorProfile('Only verified Windows PE x64 runtime profiles are supported') from exc
    if pe.FILE_HEADER.Machine!=0x8664:raise RuntimeErrorProfile('Runtime architecture is not verified Windows x64')
    marker=b'pyarmor-vax-'+runtime_id.encode('ascii')
    locations=[m.start() for m in re.finditer(re.escape(marker)+b'\x00\x00',data)]
    if len(locations)!=1:raise RuntimeErrorProfile('Runtime license marker is missing or ambiguous')
    prefix=locations[0];prefix_rva=pe.get_rva_from_offset(prefix)
    candidates=[]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    for match in re.finditer(re.escape(b'\x48\x8d\x15'),data):
        offset=match.start()
        if offset+7>len(data):continue
        rva=pe.get_rva_from_offset(offset)
        if rva+7+struct.unpack_from('<i',data,offset+3)[0]!=prefix_rva:continue
        instructions=list(md.disasm(data[offset:offset+600],pe.OPTIONAL_HEADER.ImageBase+rva))
        if not any(i.mnemonic=='mov' and i.op_str=='r8d, 0x14' for i in instructions[:5]):continue
        for index,inst in enumerate(instructions):
            if inst.mnemonic!='mov' or inst.op_str!='r8d, 0x10e':continue
            before=instructions[:index]
            refs=[]
            for i in before:
                if i.mnemonic=='lea' and len(i.operands)==2 and i.operands[0].reg==capstone.x86.X86_REG_RSI and i.operands[1].type==capstone.x86.X86_OP_MEM and i.operands[1].mem.base==capstone.x86.X86_REG_RIP:
                    refs.append(pe.get_offset_from_rva(i.address+i.size+i.operands[1].mem.disp-pe.OPTIONAL_HEADER.ImageBase))
            if refs:candidates.append((refs[-1],offset))
    candidates=list(dict.fromkeys(candidates))
    if len(candidates)!=1:raise RuntimeErrorProfile('MD5/xor blob instruction profile is absent or ambiguous')
    blob,anchor=candidates[0]
    # Fields and padding verified by the anchored MD5 routine, not pattern-scanned DER.
    base=prefix+52;ro=_u32(data,prefix+36);rs=_u32(data,prefix+40);so=_u32(data,prefix+44)
    if not 64<=rs<=4096 or not 0<=ro<=65536 or not 0<=so<=65536:raise RuntimeErrorProfile('Unsupported runtime key record layout')
    rsa=_span(data,base+ro,rs)
    if not rsa.startswith(b'0'):raise RuntimeErrorProfile('RSA record does not have the observed DER sequence tag')
    signature=base+so;signature_size=_u32(data,signature+4)
    if signature_size>65536:raise RuntimeErrorProfile('Runtime signature size limit')
    signature_bytes=_span(data,signature+32,signature_size)
    key=hashlib.md5(_span(data,prefix,20)+rsa+signature_bytes+bytes(x^0xf1 for x in _span(data,blob,0x10e))).digest()
    evidence={'runtime_sha256':digest,'profile':'windows-x64-gcc-md5-v1','prefix_offset':prefix,'md5_anchor_offset':anchor,'rsa_offset':base+ro,'rsa_size':rs,'signature_offset':signature+32,'signature_size':signature_size,'xor_blob_offset':blob,'prefix_bytes_hashed':20}
    return key,evidence

def extract_key(data,runtime_id):
    if len(data)>32<<20:raise RuntimeErrorProfile('Runtime exceeds 32 MiB extraction budget')
    return _extract(hashlib.sha256(data).hexdigest(),bytes(data),runtime_id)
