"""Chromium DataPack v4/v5 static reader."""
import struct
from pathlib import Path
from .assets import asset_entry

def inspect_pak(path):
    data=Path(path).read_bytes()
    if len(data)<12:return None
    version=struct.unpack_from('<I',data)[0]
    if version==4:
        count=struct.unpack_from('<I',data,4)[0]; aliases=0; start=9
    elif version==5:
        count,aliases=struct.unpack_from('<HH',data,8);start=12
    else:return None
    table_end=start+(count+1)*6
    if table_end+aliases*4>len(data):raise ValueError('Truncated PAK table')
    records=[struct.unpack_from('<HI',data,start+i*6) for i in range(count+1)]
    entries=[]
    for i,(identifier,offset) in enumerate(records[:-1]):
        end=records[i+1][1]
        if not table_end+aliases*4<=offset<=end<=len(data):raise ValueError('Invalid PAK offsets')
        e=asset_entry(str(identifier)+'.bin',data[offset:end],'pak',str(path),measure=False)
        e.provenance={'source_file':str(path),'file_offset':offset,'length':end-offset,'resource_id':identifier}
        entries.append(e)
    for i in range(aliases):
        identifier,index=struct.unpack_from('<HH',data,table_end+i*4)
        if index>=count:raise ValueError('Invalid PAK alias')
        entries.append(asset_entry(str(identifier)+'.bin',entries[index].payload,'pak',str(path),measure=False))
    return 'Chromium PAK',entries,[],{'Version':str(version),'Resources':str(count),'Aliases':str(aliases)}
