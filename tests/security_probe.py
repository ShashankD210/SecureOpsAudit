"""Extra adversarial checks (XSS/SQLi payloads, malformed requests, concurrency, HTML validity).

Usage: python3 tests/security_probe.py [path/to/app.py]
"""
import http.client, os, pathlib, re, subprocess, sys, tempfile, threading, time, socket
from html.parser import HTMLParser
from urllib.parse import urlencode
APP=sys.argv[1] if len(sys.argv)>1 else str(pathlib.Path(__file__).resolve().parents[1]/'app.py')
s=socket.socket(); s.bind(('127.0.0.1',0)); port=s.getsockname()[1]; s.close()
td=tempfile.mkdtemp()
p=subprocess.Popen([sys.executable,APP],env=dict(os.environ,XDG_DATA_HOME=td,SECUREOPS_PORT=str(port)),stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,stdin=subprocess.DEVNULL)
def req(m,path,body=None,h=None):
    hh={'Host':f'127.0.0.1:{port}'}; hh.update(h or {})
    c=http.client.HTTPConnection('127.0.0.1',port,timeout=8)
    if isinstance(body,dict): body=urlencode(body); hh['Content-Type']='application/x-www-form-urlencoded'
    c.putrequest(m,path,skip_host=True)
    for k,v in hh.items(): c.putheader(k,v)
    if body is not None: c.putheader('Content-Length',hh.get('Content-Length',str(len(body.encode()))))
    c.endheaders(body.encode() if body else None); r=c.getresponse(); b=r.read().decode('utf-8','replace'); st=r.status; hd=dict(r.getheaders()); c.close(); return st,hd,b
for _ in range(50):
    try: req('GET','/health'); break
    except Exception: time.sleep(.2)
tok=re.search(r'name="csrf" value="([^"]+)"',req('GET','/profile')[2]).group(1)
def post(path,d,**k): return req('POST',path,dict(d,csrf=tok),**k)
R=[]
def chk(n,c,x=''): R.append(c); print(('PASS ' if c else 'FAIL ')+n+('' if c else ' -> '+str(x)))

# 1 injection / XSS payloads round-trip safely
xss='<script>alert(1)</script>"\'><img src=x onerror=alert(2)>'
sqli="x'); DROP TABLE findings;--"
post('/findings/add',{'title':xss,'owner':sqli,'action':'a&b','likelihood':'2','impact':'2'})
st,h,b=req('GET','/findings')
chk('XSS payload escaped in findings page','<script>alert(1)' not in b and '&lt;script&gt;alert(1)' in b and 'onerror=alert(2)>' not in b.replace('&quot;','"').replace('&#x27;',"'") or '&lt;img' in b)
chk('SQL injection text stored as plain text, table intact',st==200 and 'DROP TABLE' in b)
# 2 HTML well-formedness on every page
class V(HTMLParser):
    VOID={'meta','input','br','img','hr','link'}
    def __init__(s): super().__init__(); s.stack=[]; s.err=[]
    def handle_starttag(s,t,a):
        if t not in s.VOID: s.stack.append(t)
    def handle_endtag(s,t):
        if t in s.VOID: return
        if not s.stack or s.stack[-1]!=t: s.err.append((t,list(s.stack[-3:])))
        else: s.stack.pop()
for pg in ['/','/checklist','/findings','/profile']:
    v=V(); v.feed(req('GET',pg)[2]); chk(f'HTML well-formed {pg}',not v.err and not v.stack,(v.err[:2],v.stack[:3]))
# 3 unicode, long, duplicate fields
post('/findings/add',{'title':'日本語 ✓ ñ','likelihood':'1','impact':'1'})
chk('unicode title stored',('日本語 ✓ ñ' in req('GET','/findings')[2]))
post('/findings/add',{'title':'L'*20000,'likelihood':'1','impact':'1'})
chk('over-long field truncated to 5000 (no crash)',('L'*5000 in req('GET','/findings')[2]) and ('L'*5001 not in req('GET','/findings')[2]))
st,_,_=req('POST','/findings/add',f'csrf={tok}&title=a&title=b&likelihood=1&impact=1&likelihood=5',{'Content-Type':'application/x-www-form-urlencoded'}); chk('duplicate form keys handled',st==303,st)
chk('missing likelihood defaults to 3 (no 500)',post('/findings/add',{'title':'nolik'})[0]==303)
# 4 routing edge cases
for path,exp in [('/health?x=1',200),('//',200),('/../etc/passwd',404),('/checklist/',404),('/export.csv?x=1',200),('/%00',404),('/findings/1/edit',404)]:
    st=req('GET',path)[0]; chk(f'GET {path} -> {exp}',st==exp,st)
chk('HEAD /export.csv works',req('HEAD','/export.csv')[0]==200)
chk('POST /checklist/abc 404',post('/checklist/abc',{'control':'x'})[0]==404)
chk('huge checklist id (no overflow crash)',post('/checklist/99999999999999999999999',{'control':'x','status':'Implemented'})[0] in (404,400),post('/checklist/99999999999999999999999',{'control':'x','status':'Implemented'})[0])
chk('percent-encoded garbage body no 500',req('POST','/profile',f'csrf={tok}&scope=%ZZ%F0%28',{'Content-Type':'application/x-www-form-urlencoded'})[0] in (303,400))
chk('body exactly at limit accepted/handled',req('POST','/profile',f'csrf={tok}&scope='+'a'*(1000000-len(f'csrf={tok}&scope=')))[0] in (303,400))
try: st_over=req('POST','/profile','a'*1000001)[0]
except (BrokenPipeError,ConnectionResetError,http.client.RemoteDisconnected): st_over=400
chk('body 1 byte over limit rejected (400 or connection refused by server)',st_over==400,st_over)
# 5 Host header variants
chk('localhost:port Host accepted',req('GET','/',h={'Host':f'localhost:{port}'})[0]==200)
chk('Host without port rejected',req('GET','/',h={'Host':'127.0.0.1'})[0]==403)
chk('Origin localhost accepted on POST',post('/profile',{'organization':'O'},h={'Origin':f'http://localhost:{port}'})[0]==303)
chk('Origin: null rejected',post('/profile',{'organization':'O'},h={'Origin':'null'})[0]==403)
# 6 concurrency: 100 clients released at the same instant (regression test for the listen-backlog bug)
errs=[]; N=100; bar=threading.Barrier(N)
def w(i):
    try:
        bar.wait()
        st=post('/findings/add',{'title':f'c{i}','likelihood':'1','impact':'1'})[0]
        if st!=303: errs.append(st)
    except Exception as ex: errs.append(repr(ex))
ts=[threading.Thread(target=w,args=(i,)) for i in range(N)]; [t.start() for t in ts]; [t.join() for t in ts]
b=req('GET','/findings')[2]
chk('100 simultaneous writes all succeed, none lost',not errs and all(f'>c{i}<' in b for i in range(N)),errs[:3])
# 7 CSV
csvb=req('GET','/export.csv')[2]
import csv,io; rows=list(csv.reader(io.StringIO(csvb)))
chk('CSV parses, every row has 14 columns',all(len(r)==14 for r in rows),[len(r) for r in rows if len(r)!=14][:3])
# 8 slowloris-ish: connection that sends nothing must not block others
sk=socket.create_connection(('127.0.0.1',port)); t0=time.time(); ok=req('GET','/health')[0]==200
chk('idle connection does not block other requests',ok and time.time()-t0<2); sk.close()
# 9 files
mode=oct(os.stat(td+'/secureops-audit').st_mode&0o777), oct(os.stat(td+'/secureops-audit/audit.sqlite3').st_mode&0o777)
chk('data dir 700, db 600',mode==('0o700','0o600'),mode)
p.terminate(); p.wait(3); err=p.stderr.read().decode()
chk('no server stderr output / tracebacks',not err.strip(),err[-600:])
print(f'\n{sum(R)}/{len(R)} probe checks passed'); sys.exit(0 if all(R) else 1)
