"""Read-only, version-specific PE analysis. No vendor code is executed."""
from pathlib import Path
import bisect,csv,hashlib,re,struct,sqlite3
from iced_x86 import Decoder,FlowControl,OpKind
from google.protobuf.descriptor_pb2 import FileDescriptorProto, FieldDescriptorProto
from inventory import root,base

modules=dict(U=base/'wetype_update.exe', S=base/'wetype_server.exe', R=base/'wetype_renderer.exe',
 T=root/'WetypeCore_3.0.3.11/x64/wetype_tip_core.dll', L=base/'libwxhld.dll', B=base/'wetap_business.dll',
 N=base/'ime_net.dll', M=base/'wetype_service.exe', F=base/'flurry.dll',P=base/'WXP2PTransfer.dll',
 A=base/'record_windows_plugin.dll', E=base/'sentry_flutter_plugin.dll',
 I=Path(r'C:\Windows\System32\wetype_tip.dll'), C=base/'CrashRpt1500.dll')
def varint(b,i):
    v=0
    for j in range(10):
        v |= (b[i]&127)<<(7*j)
        i+=1
        if b[i-1]<128: return v,i
    raise ValueError('bad varint')
def descriptor(b,start):
    p=start
    while b[p] in (10,18,26,34,42,50,58,66,74,80,88,98,112):
        tag=b[p]
        n,p=varint(b,p+1)
        if tag%8==2: p+=n
    return FileDescriptorProto.FromString(b[start:p])
class Image:
 def __init__(self,key):
    self.key=key
    b=self.b=modules[key].read_bytes()
    u=self.u=lambda p:struct.unpack_from('<I',b,p)[0]
    h=lambda p:struct.unpack_from('<H',b,p)[0]
    opt=u(60)+24
    assert h(opt-20)==0x8664 and h(opt)==523
    self.ib=struct.unpack_from('<Q',b,opt+24)[0]
    self.dirs=d=opt+112
    self.ss=[struct.unpack_from('<III',b,opt+h(opt-4)+40*i+12) for i in range(h(opt-18))]
    self.func={}
    if u(d+24):
        p=self.off(u(d+24))
        self.func={u(i):u(i+4) for i in range(p,p+u(d+28),12)}
    self.keys=sorted(self.func)
    self.imports={}
    p=self.off(u(d+8))
    while u(p+12):
        dll=self.cstr(u(p+12))
        x=self.off(u(p) or u(p+16))
        slot=u(p+16)
        while u(x) or u(x+4):
            self.imports[slot]=dll+'!'+(self.cstr(u(x)+2) if not u(x+4) else '#'+str(u(x)&65535))
            x+=8
            slot+=8
        p+=20
    self.exp={}
    if u(d):
        e=self.off(u(d))
        for i in range(u(e+20)):
            self.exp[u(self.off(u(e+28))+4*i)]='#'+str(u(e+16)+i)
        for i in range(u(e+24)):
            idx=h(self.off(u(e+36))+2*i)
            self.exp[u(self.off(u(e+28))+4*idx)]=self.cstr(u(self.off(u(e+32))+4*i))
 def off(self,v):
    for va,size,raw in self.ss:
        if va<=v<va+size: return v-va+raw
    return None
 def addr(self,p):
    return next((p-s+v for v,n,s in self.ss if s<=p<s+n),None)
 def cstr(self,v):
    p=self.off(v)
    return self.b[p:self.b.index(0,p)].decode('ascii','replace')
 def decode(self,fn):
    p=self.off(fn)
    return Decoder(64,self.b[p:p+self.func[fn]-fn],ip=fn)
 def scope(self,ip):
    j=bisect.bisect_right(self.keys,ip)-1
    if j>=0 and ip<self.func[self.keys[j]]:return self.keys[j]
 def protos(self):
    for m in re.finditer(rb'\n[\x01-\x7f][A-Za-z0-9./_-]+?\.proto\x12',self.b):
        if self.b[m.start()+1]!=len(m[0])-3:continue
        fd=descriptor(self.b,m.start())
        def walk(msg,prefix):
            for f in msg.field:
                yield [self.key,hex(self.addr(m.start())),fd.name,prefix+msg.name,f.number,f.name,
                       ('repeated ' if f.label==3 else '')+(f.type_name or FieldDescriptorProto.Type.Name(f.type)[5:].lower())]
            for nested in msg.nested_type:yield from walk(nested,prefix+msg.name+'.')
        for msg in fd.message_type:yield from walk(msg,fd.package+'.')
 def context(self):
    b=self.b
    strings={}
    for v,n,s in self.ss[1:]:
        for m in re.compile(rb'[ -~]{4,400}\0').finditer(b,s,s+n):
            strings[v+m.start()-s]=m[0][:-1].decode()
        for m in re.compile(rb'(?:[ -~]\x00){4,220}\0\0').finditer(b,s,s+n):
            strings[v+m.start()-s]=m[0][:-2].decode('utf-16le')
    for fn in self.keys:
        if self.off(fn) is None:continue
        for ins in self.decode(fn):
            if ins.is_ip_rel_memory_operand:
                dest=ins.ip_rel_memory_address
                if dest in self.imports:
                    yield self.key,fn,ins.ip,'api',dest,self.imports[dest]
                elif dest in strings:
                    yield self.key,fn,ins.ip,'str',dest,strings[dest]
            elif ins.flow_control in (FlowControl.CALL,FlowControl.UNCONDITIONAL_BRANCH) and ins.op0_kind==OpKind.NEAR_BRANCH64:
                dest=ins.near_branch_target
                if dest in self.func:
                    yield self.key,fn,ins.ip,'call',dest,''
                else:
                    p=self.off(dest)
                    if p and b[p:p+2]==b'\xff\x25':
                        slot=dest+6+struct.unpack_from('<i',b,p+2)[0]
                        if slot in self.imports:
                            yield self.key,fn,ins.ip,'thunk',dest,self.imports[slot]
if __name__=='__main__':
 Path('dist').mkdir(exist_ok=True)
 db=sqlite3.connect('dist/audit.db')
 db.execute('drop table if exists refs')
 db.execute('create table refs(m,fn,ip,k,d,t)')
 with open('Protocol-Fields.csv','w',encoding='utf-8-sig',newline='') as out,open('Audit-Files.csv','w',encoding='utf-8-sig',newline='') as index:
    w=csv.writer(out)
    w.writerow(['Module','DescriptorRVA','Schema','Message','Number','Field','Type'])
    hashes=csv.writer(index)
    hashes.writerow(['Key','File','SHA256','Functions','Fields'])
    for key,path in modules.items():
        a=Image(key)
        rows=list(a.protos())
        print(key,len(a.func),len(rows),flush=True)
        hashes.writerow([key,path.name,hashlib.sha256(a.b).hexdigest(),len(a.func),len(rows)])
        w.writerows(rows)
        db.executemany('insert into refs values(?,?,?,?,?,?)',a.context())
        db.commit()
 db.execute('create index byfn on refs(m,fn)')
 db.execute('create index bydest on refs(m,d)')
 db.commit()
