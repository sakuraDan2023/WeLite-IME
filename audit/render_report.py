"""Generate a local, searchable reader. No third-party scripts or remote assets."""
import csv,html,markdown,re
from pathlib import Path
from collections import defaultdict

def md(s): return markdown.markdown(s,extensions=['tables','sane_lists'])
def esc(x):return html.escape(x,quote=True)
data=Path('Reverse-Inventory.md').read_text(encoding='utf-8-sig')
appendix=Path('Dictionary-Sync.md').read_text(encoding='utf-8-sig')
data=data.replace('](Dictionary-Sync.md)','](#dictionary-sync)')
trace=defaultdict(list)
with open('Behavior-Trace.csv',encoding='utf-8-sig') as source:
    for row in csv.DictReader(source):
        if row['Evidence']=='location':
            trace[row['Case']].append([row[k] for k in ('Module','AnchorRVA','FunctionRVA','SymbolOrInstruction')])
toc=[]
body=[]
for i,chunk in enumerate(re.split(r'(?m)(?=^#{2,3} )',data)):
    title,_,rest=chunk.partition('\n')
    if not i:
        body.append(md(chunk))
        continue
    is_case=title.startswith('### ')
    name=title.lstrip('# ')
    slug='item'+name[:2] if is_case else 'group'+str(i)
    toc.append('<a class="'+('case' if is_case else 'group')+'" href="#'+slug+'">'+esc(name)+'</a>')
    block='<section id="'+slug+'">'+md(chunk)
    if is_case:
        points=trace[name[:2]]
        block+='<details><summary>复核本项的 '+str(len(points))+' 个地址</summary><table><thead><tr><th>模块</th><th>位置</th><th>所属范围起点</th><th>该处指令</th></tr></thead><tbody>'
        for point in points:
            block+='<tr>'+''.join('<td><code>'+esc(value)+'</code></td>' for value in point)+'</tr>'
        block+='</tbody></table></details>'
    body.append(block+'</section>')
toc.append('<a class="group" href="#dictionary-sync">附录 · 个人词库收发与静默上传</a>')
body.append('<section id="dictionary-sync">'+md(appendix)+'</section>')
page="""<!doctype html>
<html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>微信输入法 3.0.3.11 · 行为审计</title>
<style>
*{box-sizing:border-box}body{margin:0;color:#1c3038;background:#fafbf9;font:16px/1.82 "Microsoft Yahei",sans-serif}nav{background:#102e36;color:#ecfffd;position:fixed;inset:0 auto 0 0;width:300px;padding:24px 18px;overflow:auto}nav strong{font-size:20px;letter-spacing:1px}nav a{display:block;color:#c5dcd9;text-decoration:none;font-size:13px;line-height:1.55;padding:6px 8px}nav .group{color:#fff;font-size:15px;margin-top:12px;border-top:1px solid #33515a;padding-top:12px}nav a:hover,nav a.active{background:#24545a;color:white}input{width:100%;margin:16px 0 0;padding:12px;border:0;border-radius:4px;font:inherit;font-size:14px}small{display:block;color:#a6d9cd;padding-top:5px}main{margin-left:300px;max-width:1220px;padding:32px clamp(22px,5vw,82px) 140px;overflow-wrap:anywhere}h1{font-size:32px;line-height:1.45}h2{font-size:24px;color:#0b605e;margin-top:46px}h3{font-size:20px;border-top:1px solid #c9d6d4;padding-top:24px;margin-top:36px}a,summary{color:#06685f}summary{cursor:pointer;font-size:14px}code{font:14px/1.45 Consolas,monospace;color:#14514c;background:#e6f0ed;padding:1px 4px}table{border-collapse:collapse;width:100%;font-size:14px;line-height:1.7;background:white}td,th{padding:9px 11px;text-align:left;border:1px solid #d6e0de;vertical-align:top}th{background:#e2eeea}tr:nth-child(even){background:#f3f7f6}details{background:#f0f6f4;padding:8px 12px}section{scroll-margin:20px}li{margin:8px 0}[hidden]{display:none!important}@media(max-width:850px){nav{position:relative;width:auto;max-height:34vh}main{margin:0;padding:18px}h1{font-size:24px}table{display:block;overflow:auto}}@media print{body{background:white;font-size:11pt}nav,details{display:none}main{margin:0;padding:0}tr,h2,h3{break-inside:avoid}h2,h3{break-after:avoid}}
</style>
<nav><strong>微信输入法 · 3.0.3.11</strong><input type="search" aria-label="搜索目录及正文" placeholder="查找词库、语音、上报或地址"><small aria-live="polite">40 项分析 · 目录检索</small>__NAV__</nav>
<main>__DOC__</main>
<script>
const input=document.querySelector('input'), links=[...document.querySelectorAll('nav a')];
input.addEventListener('input',()=>{
 let n=0, query=input.value.toLowerCase().trim();
 for(const a of links){
   const el=document.querySelector(a.hash);
   a.hidden=!!query&&!el.textContent.toLowerCase().includes(query);
   if(!a.hidden&&a.classList.contains('case'))n++;
 }
 document.querySelector('small').textContent=query?'匹配 '+n+' 项 · 只筛选目录':'40 项分析 · 目录检索';
});
function update(){for(const a of links)a.classList.toggle('active',a.hash===location.hash)}
window.addEventListener('hashchange',update);update();
</script></html>"""
Path('Reverse-Inventory.html').write_text(page.replace('__NAV__',''.join(toc)).replace('__DOC__',''.join(body)),encoding='utf-8',newline='\n')
