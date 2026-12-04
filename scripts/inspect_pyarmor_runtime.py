"""Reproduce static runtime key-profile evidence. Does not load the input PE."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
import capstone
import pefile
from kestrel.core.normalize.pyarmor_runtime import extract_key

def inspect(path,runtime_id):
    data=path.read_bytes()
    key,evidence=extract_key(data,runtime_id)
    pe=pefile.PE(data=data,fast_load=True)
    offset=evidence['md5_anchor_offset']
    address=pe.OPTIONAL_HEADER.ImageBase+pe.get_rva_from_offset(offset)
    disassembler=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    instructions=[{'address':hex(i.address),'mnemonic':i.mnemonic,'operands':i.op_str} for i in disassembler.disasm(data[offset:offset+600],address)]
    return {**evidence,'key_sha256':hashlib.sha256(key).hexdigest(),'instructions':instructions,'input_executed':False}

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('runtime',type=Path);parser.add_argument('--runtime-id',default='000000');parser.add_argument('--output',type=Path)
    args=parser.parse_args();report=json.dumps(inspect(args.runtime,args.runtime_id),indent=2)
    if args.output:
        with args.output.open('x',encoding='utf-8') as stream:stream.write(report)
    else:print(report)
