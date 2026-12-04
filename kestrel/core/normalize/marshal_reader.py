"""Bounded CPython marshal reader with an explicit PyArmor code trailer dialect.

Reads data records only: never creates or executes code objects. Keeps spans so
normalization can preserve references and replace only verified byte segments.
"""
from dataclasses import dataclass, field
import struct

@dataclass
class Node:
    kind: str
    value: object = None
    start: int = 0
    end: int = 0
    payload_start: int = 0
    fields: dict = field(default_factory=dict)

class MarshalError(ValueError):
    pass

class Reader:
    def __init__(self, data, version, *, pyarmor=False):
        if version not in ('3.11','3.12'):
            raise MarshalError('Unsupported marshal/opcode version: '+version)
        self.data=data;self.pos=0;self.version=version;self.pyarmor=pyarmor
        self.refs=[];self.codes=[];self.trailers=[];self.count=0
    def take(self,n):
        if n<0 or n>len(self.data)-self.pos:raise MarshalError('Truncated or invalid marshal length')
        value=self.data[self.pos:self.pos+n];self.pos+=n;return value
    def integer(self):return struct.unpack('<i',self.take(4))[0]
    def length(self,small=False):
        n=self.take(1)[0] if small else self.integer()
        if n<0 or n>1000000:raise MarshalError('Marshal collection/string limit')
        return n
    def read(self,depth=0):
        self.count+=1
        if depth>120 or self.count>100000:raise MarshalError('Marshal complexity limit')
        start=self.pos;tag=self.take(1)[0];kind=chr(tag&127)
        if kind=='r':
            index=self.integer()
            if not 0<=index<len(self.refs):raise MarshalError('Invalid marshal reference')
            return self.refs[index]
        node=Node(kind,start=start)
        if tag&128:self.refs.append(node)
        if kind in '0NFTS.':node.value={'N':None,'F':False,'T':True}.get(kind)
        elif kind=='i':node.value=self.integer()
        elif kind=='I':node.value=struct.unpack('<q',self.take(8))[0]
        elif kind=='l':
            n=self.integer()
            if abs(n)>10000:raise MarshalError('Marshal integer limit')
            digits=struct.unpack('<'+'H'*abs(n),self.take(2*abs(n)))
            node.value=sum(x<<(15*i) for i,x in enumerate(digits))*(-1 if n<0 else 1)
        elif kind in 'g':node.value=struct.unpack('<d',self.take(8))[0]
        elif kind=='y':node.value=struct.unpack('<dd',self.take(16))
        elif kind in 'fx':
            node.value=[self.take(self.take(1)[0]) for _ in range(2 if kind=='x' else 1)]
        elif kind in 'stuaAzZ':
            n=self.length(kind in 'zZ');node.payload_start=self.pos;raw=self.take(n)
            node.value=raw if kind=='s' else raw.decode('utf-8','surrogatepass')
        elif kind in '([<>)':
            n=self.length(kind==')');node.value=[self.read(depth+1) for _ in range(n)]
        elif kind=='{':
            node.value=[]
            while True:
                key=self.read(depth+1)
                if key.kind=='0':break
                node.value.append((key,self.read(depth+1)))
        elif kind=='c':
            self.codes.append(node)
            node.fields['header']=self.take(20)
            for name in ('code','consts','names','localsplusnames','localspluskinds','filename','name','qualname'):
                node.fields[name]=self.read(depth+1)
            node.fields['firstlineno']=self.integer()
            node.fields['linetable']=self.read(depth+1)
            node.fields['exceptiontable']=self.read(depth+1)
            if self.pyarmor:
                trailer=self.pos;n=self.take(1)[0];node.fields['pyarmor_trailer']=self.take(n)
                self.trailers.append((trailer,self.pos))
        else:raise MarshalError('Unsupported marshal tag '+repr(kind)+' at '+str(start))
        node.end=self.pos
        return node
    def parse(self):
        root=self.read()
        if root.kind!='c':raise MarshalError('Marshal root is not code')
        if self.pos!=len(self.data):raise MarshalError('Unconsumed marshal bytes: '+str(len(self.data)-self.pos))
        return root
