"""Check the annotated function RVAs and emit a small, privacy-safe evidence index."""
from audit import Image,modules
from pathlib import Path
import csv,hashlib,re,sqlite3
from collections import defaultdict

def check(test,msg):
    if not test: raise ValueError(msg)

def cases(report):
    result=defaultdict(list)
    for n,chunk in re.findall(r'(?ms)^### (\d\d) [^\n]*\n(.*?)(?=^#{1,3} |\Z)',report):
        for mod,fn in re.findall(r'`([A-Z]):([0-9A-F]{4,8})`',chunk):
            result[n].append((mod,int(fn,16)))
    check(set(result)=={f'{i:02}' for i in range(1,41)},'Incomplete case coverage')
    return result

def main():
    report=Path('Reverse-Inventory.md').read_text(encoding='utf-8-sig')
    entries=cases(report)
    db=sqlite3.connect('file:dist/audit.db?mode=ro',uri=True)
    bymod=defaultdict(set)
    for rows in entries.values():
        for m,f in rows:bymod[m].add(f)
    # Only export public symbol names and instruction references. No string dumps.
    indexed=defaultdict(list)
    with open('Audit-Files.csv',encoding='utf-8-sig') as source:
        for record in csv.DictReader(source):
            m=record['Key']
            a=Image(m)
            check(hashlib.sha256(a.b).hexdigest()==record['SHA256'],m+' changed')
            for addr in sorted(bymod[m]):
                fn=a.scope(addr)
                check(fn is not None, f'{m}:{addr:X} has no function range')
                seq={i.ip:i for i in a.decode(fn)}
                check(addr in seq, f'{m}:{addr:X} not instruction aligned')
                key=(m,addr)
                indexed[key].append((fn,addr,'location',str(seq[addr])))
                for ip,kind,d,t in db.execute('select ip,k,d,t from refs where m=? and fn=? order by ip',(m,fn)):
                    if kind=='call' and d in bymod[m]:
                        indexed[key].append((fn,ip,'internal branch',f'{m}:{d:X}'))
                    if kind in ('api','thunk') and re.fullmatch(r'[.\w-]+![\w@?#$]+',t):
                        indexed[key].append((fn,ip,kind,t))
                    if kind=='str' and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_:./]{4,120}',t) and not re.search('key=|token=|password|https?://',t,re.I):
                        indexed[key].append((fn,ip,'literal name',t))
    with open('Behavior-Trace.csv','w',encoding='utf-8-sig',newline='') as out:
        w=csv.writer(out)
        w.writerow(['Case','Module','AnchorRVA','FunctionRVA','InstructionRVA','Evidence','SymbolOrInstruction'])
        for case,rows in sorted(entries.items()):
            for key in dict.fromkeys(rows):
                check(key in indexed,str(key))
                for fn,ip,k,t in indexed[key]:
                    w.writerow([case,key[0],hex(key[1]),hex(fn),hex(ip),k,t])
    print(len(entries),'cases;',len(indexed),'distinct anchors')
if __name__=='__main__':main()
