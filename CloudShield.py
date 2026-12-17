#!/usr/bin/env python3
#!/usr/bin/env python3
"""CloudShield AI - single-file, local, educational cybersecurity prototype.

Run:            python CloudShield.py
Self-test:      python CloudShield.py --test
Set a password: python CloudShield.py --set-password EMAIL
Enrol MFA:      python CloudShield.py --setup-mfa EMAIL

Secrets come from environment variables or a local .env file (see .env.example).
"""
import argparse, base64, contextlib, csv, getpass, hashlib, hmac, io, ipaddress, json, os, re, secrets, sqlite3, struct, sys, tempfile, threading, time, urllib.parse, urllib.request, webbrowser
from collections import defaultdict
from pathlib import Path

if sys.version_info < (3, 10): raise SystemExit('Python 3.10+ is required')
try:
    import uvicorn
    from dotenv import load_dotenv
    from fastapi import FastAPI, Request, Response, HTTPException
    from fastapi.responses import HTMLResponse, JSONResponse
except ImportError as exc:
    raise SystemExit(f'Missing dependency "{exc.name}". Install with: python -m pip install -r requirements.txt')

ROOT=Path(__file__).resolve().parent
load_dotenv(ROOT/'.env')  # real environment variables take priority over .env
def env(name,default=''):return os.environ.get(name,'').strip() or default
DB=ROOT/Path(env('CLOUDSHIELD_DB','CloudShield.sqlite3')).expanduser()
HOST='127.0.0.1'
DEFAULT_ADMIN_EMAIL='admin@cloudshield.local'
MIN_PASSWORD=12
PBKDF2_ITERATIONS=600_000
TOTP_STEP=30
MAX_BODY=2*1024*1024
LOCK=threading.RLock()
FAILURES=defaultdict(list)       # failed logins per client address
OTP_FAILURES=defaultdict(list)   # failed MFA codes per user id
ROLES={'requester':0,'analyst':1,'admin':2}
SEVERITIES=('Low','Medium','High','Critical')
HELP='''CloudShield AI is a local teaching prototype. Start with the Overview and synthetic Telemetry. Analyze a URL, email, or network CSV/JSON record; findings and evidence are saved. Open an incident, add notes, assign an analyst, and resolve it. Register a device, enrol MFA from the terminal (python CloudShield.py --setup-mfa EMAIL), then try the Zero Trust Access page with the Demo Vault resource: administrator, trusted device and a current authenticator code = ALLOW; missing code = VERIFY; high risk, blocked device or missing role = DENY. Protected content is returned only after a server-side ALLOW decision. Rules and policies can be changed by an administrator. Reputation lookups are optional and need an API key. No analyzer visits submitted URLs. Risk scores are explainable rules, not ML predictions or proof of safety. The server binds to localhost only.'''

def ts(): return int(time.time())
@contextlib.contextmanager
def conn():
    """One transaction per block: commit on success, roll back on error, always close."""
    c=sqlite3.connect(str(DB),timeout=10)
    try:
        c.row_factory=sqlite3.Row
        c.execute('PRAGMA foreign_keys=ON');c.execute('PRAGMA busy_timeout=10000')
        with c:yield c
    finally:c.close()
def rows(c,q,p=()): return [dict(r) for r in c.execute(q,p)]
def one(c,q,p=()): return c.execute(q,p).fetchone()
def audit(c,actor,action,details=''):
    prev=one(c,'SELECT chain_hash FROM audit ORDER BY id DESC LIMIT 1')
    prev=prev[0] if prev else 'GENESIS'; when=ts(); details=str(details)[:500]
    content=f'{prev}|{when}|{actor}|{action}|{details}'
    digest=hashlib.sha256(content.encode()).hexdigest()
    c.execute('INSERT INTO audit(at,actor,action,details,prev_hash,chain_hash) VALUES(?,?,?,?,?,?)',(when,actor,action,details,prev,digest))
def _b64(raw):return base64.b64encode(raw).decode()
def password_hash(p,salt=None,iterations=PBKDF2_ITERATIONS):
    salt=salt or secrets.token_bytes(16)
    return f'pbkdf2_sha256${iterations}${_b64(salt)}${_b64(hashlib.pbkdf2_hmac("sha256",p.encode(),salt,iterations))}'
def password_ok(p,h):
    try:
        if h.startswith('pbkdf2_sha256$'):
            _,iterations,salt,digest=h.split('$')
            salt,digest,iterations=base64.b64decode(salt),base64.b64decode(digest),int(iterations)
        else:  # hashes written by the original prototype
            raw=base64.b64decode(h,validate=True);salt,digest,iterations=raw[:16],raw[16:],310000
        return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',p.encode(),salt,iterations),digest)
    except (ValueError,TypeError):return False
DUMMY_HASH=password_hash(secrets.token_urlsafe(16))  # equalises timing for unknown accounts
def password_problem(p):
    if not MIN_PASSWORD<=len(p)<=1024:return f'Password must be {MIN_PASSWORD} to 1024 characters'
    if len(set(p))<5:return 'Password is too repetitive'
    return None

# Time-based one-time passwords (RFC 6238, HMAC-SHA1, 6 digits, 30 seconds)
def new_totp_secret():return base64.b32encode(secrets.token_bytes(20)).decode()
def totp_key(secret):
    s=secret.replace(' ','').upper().rstrip('=')
    return base64.b32decode(s+'='*(-len(s)%8))
def totp_code(secret,counter):
    mac=hmac.new(totp_key(secret),struct.pack('>Q',counter),hashlib.sha1).digest();o=mac[-1]&15
    return f'{(int.from_bytes(mac[o:o+4],"big")&0x7fffffff)%1_000_000:06d}'
def totp_match(secret,code,last_counter=0,now=None):
    """Return the matching time step, or None. Accepts one step of clock drift; never reuses a step."""
    if not secret or not re.fullmatch(r'[0-9]{6}',code):return None
    step=int((time.time() if now is None else now)//TOTP_STEP)
    for counter in (step-1,step,step+1):
        if counter>last_counter and hmac.compare_digest(totp_code(secret,counter),code):return counter
    return None
def verify_otp(c,user,code):
    if not code:return False
    uid=user['id'];OTP_FAILURES[uid]=[x for x in OTP_FAILURES[uid] if x>ts()-300]
    require(len(OTP_FAILURES[uid])<5,'Too many MFA attempts; retry in five minutes',429)
    row=one(c,'SELECT otp_secret,otp_counter FROM users WHERE id=?',(uid,))
    counter=totp_match(row['otp_secret'],code,row['otp_counter'])
    if counter is None:OTP_FAILURES[uid].append(ts());return False
    OTP_FAILURES[uid]=[];c.execute('UPDATE users SET otp_counter=? WHERE id=?',(counter,uid));return True
def severity(score):return 'Critical' if score>=80 else 'High' if score>=60 else 'Medium' if score>=30 else 'Low'
def limited(v,n=200):return isinstance(v,str) and 1<=len(v.strip())<=n
def require(condition,message='Invalid input',status=400):
    if not condition:raise HTTPException(status,message)
def config(c,key,default=None):
    r=one(c,'SELECT value FROM settings WHERE key=?',(key,));return r[0] if r else default

def read_new_password(prompt):
    if not sys.stdin.isatty():return sys.stdin.readline().rstrip('\r\n')
    first=getpass.getpass(prompt)
    if first!=getpass.getpass('Repeat it: '):raise SystemExit('Passwords did not match')
    return first
def admin_setup(email=None,password=None,totp_secret=None):
    email=(email or env('CLOUDSHIELD_ADMIN_EMAIL',DEFAULT_ADMIN_EMAIL)).strip().lower()
    if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email):raise SystemExit('CLOUDSHIELD_ADMIN_EMAIL is not a valid email address')
    password=password or os.environ.get('CLOUDSHIELD_ADMIN_PASSWORD','')
    if not password:
        if not sys.stdin.isatty():raise SystemExit('First run: set CLOUDSHIELD_ADMIN_PASSWORD (environment or .env file)')
        password=read_new_password(f'First run. Choose a password for {email}: ')
    if password_problem(password):raise SystemExit(password_problem(password))
    if totp_secret is None:totp_secret=env('CLOUDSHIELD_ADMIN_TOTP_SECRET')
    if totp_secret:
        try:valid=len(totp_key(totp_secret))>=16
        except ValueError:valid=False
        if not valid:raise SystemExit('CLOUDSHIELD_ADMIN_TOTP_SECRET must be base32 with at least 26 characters')
    return email,password,totp_secret

def init_db(admin_email=None,admin_password=None,admin_totp=None,check_legacy=True):
    DB.parent.mkdir(parents=True,exist_ok=True)
    with LOCK,conn() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,name TEXT NOT NULL,role TEXT NOT NULL,password_hash TEXT NOT NULL,otp_secret TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,csrf TEXT NOT NULL,expires INTEGER NOT NULL,FOREIGN KEY(user_id) REFERENCES users(id));
CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY,name TEXT NOT NULL,owner_id INTEGER NOT NULL,posture TEXT NOT NULL,registered_at INTEGER NOT NULL,FOREIGN KEY(owner_id) REFERENCES users(id));
CREATE TABLE IF NOT EXISTS resources(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL,description TEXT NOT NULL,min_role TEXT NOT NULL,content TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policies(id INTEGER PRIMARY KEY,resource_id INTEGER UNIQUE NOT NULL,min_role TEXT NOT NULL,trusted_device INTEGER NOT NULL,mfa INTEGER NOT NULL,max_risk INTEGER NOT NULL,enabled INTEGER NOT NULL,FOREIGN KEY(resource_id) REFERENCES resources(id));
CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,field TEXT NOT NULL,operator TEXT NOT NULL,value TEXT NOT NULL,points INTEGER NOT NULL,explanation TEXT NOT NULL,enabled INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS telemetry(id INTEGER PRIMARY KEY,at INTEGER NOT NULL,kind TEXT NOT NULL,source TEXT NOT NULL,domain TEXT,ip TEXT,user_ref TEXT,device TEXT,score INTEGER NOT NULL,severity TEXT NOT NULL,summary TEXT NOT NULL,synthetic INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS analyses(id INTEGER PRIMARY KEY,at INTEGER NOT NULL,kind TEXT NOT NULL,input_json TEXT NOT NULL,score INTEGER NOT NULL,severity TEXT NOT NULL,findings_json TEXT NOT NULL,telemetry_id INTEGER,FOREIGN KEY(telemetry_id) REFERENCES telemetry(id));
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,title TEXT NOT NULL,severity TEXT NOT NULL,status TEXT NOT NULL,assignee_id INTEGER,description TEXT NOT NULL,false_positive INTEGER NOT NULL DEFAULT 0,FOREIGN KEY(assignee_id) REFERENCES users(id));
CREATE TABLE IF NOT EXISTS incident_evidence(incident_id INTEGER NOT NULL,telemetry_id INTEGER NOT NULL,PRIMARY KEY(incident_id,telemetry_id));
CREATE TABLE IF NOT EXISTS incident_timeline(id INTEGER PRIMARY KEY,incident_id INTEGER NOT NULL,at INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,note TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY,at INTEGER NOT NULL,user_id INTEGER NOT NULL,device_id INTEGER,resource_id INTEGER NOT NULL,decision TEXT NOT NULL,reason TEXT NOT NULL,risk INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,details TEXT NOT NULL,prev_hash TEXT NOT NULL,chain_hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit immutable'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit immutable'); END;
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);''')
        if 'otp_counter' not in [r['name'] for r in c.execute('PRAGMA table_info(users)')]:
            c.execute('ALTER TABLE users ADD COLUMN otp_counter INTEGER NOT NULL DEFAULT 0')
        fresh=False
        if not one(c,'SELECT id FROM users LIMIT 1'):
            fresh=True
            email,password,secret=admin_setup(admin_email,admin_password,admin_totp)
            c.execute('INSERT INTO users(email,name,role,password_hash,otp_secret) VALUES(?,?,?,?,?)',(email,'Security Administrator','admin',password_hash(password),secret))
            for demo_email,name,role in (('analyst@cloudshield.local','SOC Analyst','analyst'),('requester@cloudshield.local','Access Requester','requester')):
                c.execute('INSERT INTO users(email,name,role,password_hash,otp_secret) VALUES(?,?,?,?,?)',(demo_email,name,role,password_hash(secrets.token_urlsafe(20)),''))
        elif check_legacy:
            for u in rows(c,"SELECT email,password_hash FROM users WHERE active=1 AND role='admin'"):
                if password_ok('admin123',u['password_hash']):
                    raise SystemExit(f"{u['email']} still uses the old demo password. Run: python CloudShield.py --set-password {u['email']}")
        if not one(c,'SELECT id FROM resources LIMIT 1'):
            for name,description,role,content in [('Demo Dashboard','General security overview','requester','Demo Dashboard: authorized general overview.'),('Demo Evidence','Investigation evidence','analyst','Demo Evidence: synthetic incident records.'),('Demo Vault','Administrator protected secret','admin','Demo Vault: synthetic confidential training document.')]:
                cur=c.execute('INSERT INTO resources(name,description,min_role,content) VALUES(?,?,?,?)',(name,description,role,content));rid=cur.lastrowid
                c.execute('INSERT INTO policies(resource_id,min_role,trusted_device,mfa,max_risk,enabled) VALUES(?,?,?,?,?,1)',(rid,role,1 if role!='requester' else 0,1,69))
        if not one(c,'SELECT id FROM devices LIMIT 1'):
            c.execute('INSERT INTO devices(name,owner_id,posture,registered_at) VALUES(?,?,?,?)',('Admin laptop',1,'trusted',ts()))
            c.execute('INSERT INTO devices(name,owner_id,posture,registered_at) VALUES(?,?,?,?)',('Unpatched test device',1,'untrusted',ts()))
        if not one(c,'SELECT id FROM rules LIMIT 1'):
            defaults=[('url','is_ip','eq','true',25,'URL uses an IP address'),('url','scheme','eq','http',20,'Connection is unencrypted'),('url','punycode','eq','true',25,'Punycode may disguise a domain'),('url','shortener','eq','true',20,'URL shortener obscures destination'),('url','suspicious_words','gte','1',20,'URL contains credential or urgency terms'),('url','subdomains','gte','3',15,'Unusually deep subdomain'),('url','suspicious_chars','gte','1',15,'URL contains suspicious characters or encoding'),('email','reply_mismatch','eq','true',25,'Reply-To domain differs from sender'),('email','credential_request','eq','true',30,'Message requests credentials'),('email','urgent_payment','eq','true',35,'Urgent payment language'),('email','bad_links','gte','1',25,'Embedded suspicious link'),('email','header_mismatch','eq','true',20,'From and Return-Path mismatch'),('email','risky_attachment','eq','true',25,'Risky attachment metadata'),('network','bad_port','eq','true',20,'Sensitive or commonly abused port'),('network','high_bytes','eq','true',25,'Unusual traffic volume'),('network','repeated','eq','true',25,'Repeated connections'),('network','high_frequency','eq','true',25,'High connection frequency'),('network','public_to_private','eq','true',15,'Public source to private destination')]
            c.executemany('INSERT INTO rules(kind,field,operator,value,points,explanation,enabled) VALUES(?,?,?,?,?,?,1)',defaults)
        if not one(c,'SELECT id FROM telemetry LIMIT 1'):
            demo=[('network','Synthetic office DNS',None,'192.0.2.10','requester@cloudshield.local','Admin laptop',5,'Normal synthetic DNS traffic'),('url','Synthetic phishing example','login-verify.example','198.51.100.8','requester@cloudshield.local','Unpatched test device',85,'Suspicious login link'),('email','Synthetic payment lure','login-verify.example','198.51.100.8','requester@cloudshield.local','Unpatched test device',80,'Urgent payment and credential request'),('network','Synthetic connection burst',None,'198.51.100.8','requester@cloudshield.local','Unpatched test device',75,'Repeated high-volume connections')]
            for i,(kind,source,domain,ip,user,device,score,summary) in enumerate(demo):c.execute('INSERT INTO telemetry(at,kind,source,domain,ip,user_ref,device,score,severity,summary,synthetic) VALUES(?,?,?,?,?,?,?,?,?,?,1)',(ts()-3600+i*120,kind,source,domain,ip,user,device,score,severity(score),summary))
            c.execute('INSERT INTO incidents(created_at,updated_at,title,severity,status,description) VALUES(?,?,?,?,?,?)',(ts(),ts(),'Synthetic correlated phishing scenario','Critical','Open','Demo evidence shares domain, IP, user, device and time window.'))
            c.executemany('INSERT INTO incident_evidence VALUES(?,?)',[(1,2),(1,3),(1,4)])
            c.execute('INSERT INTO incident_timeline(incident_id,at,actor,action,note) VALUES(?,?,?,?,?)',(1,ts(),'system','created','Synthetic demonstration incident'))
        c.execute('DELETE FROM sessions WHERE expires<?',(ts(),))
        if fresh:audit(c,'system','initialized','Synthetic demonstration data')
    with contextlib.suppress(OSError):os.chmod(DB,0o600)

# ---------- Explainable detection and correlation ----------
SHORTENERS={'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','buff.ly','cutt.ly','rebrand.ly'}
WORDS=('login','verify','password','secure','urgent','account','update','wallet','payment')
RISKY_EXT=('.exe','.scr','.js','.vbs','.bat','.cmd','.ps1','.zip','.iso','.html')
def url_features(url):
    require(limited(url,2048),'Provide a URL (up to 2048 characters)')
    try:p=urllib.parse.urlsplit(url.strip())
    except ValueError:raise HTTPException(400,'Invalid URL')
    require(p.scheme.lower() in ('http','https') and p.hostname is not None,'Only HTTP/HTTPS URLs are supported')
    host=p.hostname.lower().rstrip('.')
    require(len(host)<=253 and not any(ord(x)<33 for x in host),'Invalid host')
    try:ipaddress.ip_address(host);is_ip=True
    except ValueError:is_ip=False
    decoded=urllib.parse.unquote(url.lower())
    return {'scheme':p.scheme.lower(),'domain':host,'is_ip':is_ip,'punycode':'xn--' in host,'shortener':host in SHORTENERS,'suspicious_words':sum(w in decoded for w in WORDS),'subdomains':max(0,len(host.split('.'))-2),'suspicious_chars':int('@' in p.netloc or '\\' in url or '%00' in url.lower() or url.count('%')>=3 or url.count('-')>=4),'user_info':bool(p.username or p.password)}
def email_domain(address):
    a=str(address or '').strip().lower();m=re.search(r'<?[\w.+-]+@([\w.-]+)>?',a)
    return m.group(1) if m else ''
def email_features(data):
    sender=data.get('sender','');reply=data.get('reply_to','');subject=data.get('subject','');body=data.get('body','');ret=data.get('return_path','');attachments=data.get('attachments',[])
    require(limited(sender,250) and email_domain(sender) and isinstance(reply,str) and len(reply)<=250 and isinstance(subject,str) and len(subject)<=500 and isinstance(body,str) and len(body)<=20000 and isinstance(ret,str) and len(ret)<=250 and isinstance(attachments,list) and len(attachments)<=30,'Invalid email metadata')
    require(all(isinstance(a,dict) and limited(a.get('name',''),250) and type(a.get('size',0)) is int and 0<=a.get('size',0)<=10**10 for a in attachments),'Invalid attachment metadata')
    links=re.findall(r'https?://[^\s<>"\']+',body,re.I)[:30]
    bad=0; domains=[]
    for link in links:
        try:
            f=url_features(link.rstrip('.,;)'));domains.append(f['domain'])
            if f['scheme']=='http' or f['is_ip'] or f['punycode'] or f['shortener'] or f['suspicious_words']:bad+=1
        except HTTPException:bad+=1
    text=(subject+' '+body).lower()
    return {'sender_domain':email_domain(sender),'reply_mismatch':bool(reply and email_domain(reply)!=email_domain(sender)),'credential_request':bool(re.search(r'\b(passwords?|otp|verification codes?|sign.?in|login|credentials?)\b',text)),'urgent_payment':bool(re.search(r'\b(urgent(ly)?|immediately|within 24 hours|today)\b',text) and re.search(r'\b(payments?|invoices?|wire|bank(ing)?|transfers?|gift ?cards?)\b',text)),'bad_links':bad,'header_mismatch':bool(ret and email_domain(ret)!=email_domain(sender)),'risky_attachment':any(str(a['name']).lower().endswith(RISKY_EXT) for a in attachments),'domains':domains,'links':links}
def valid_ip(s):
    try:return str(ipaddress.ip_address(str(s)))
    except ValueError:raise HTTPException(400,'Invalid IP address')
def network_features(record):
    src=valid_ip(record.get('source_ip'));dst=valid_ip(record.get('destination_ip'))
    port=record.get('destination_port');bytes_=record.get('bytes',0);count=record.get('connections',1);duration=record.get('duration_seconds',60);proto=str(record.get('protocol','')).upper()
    require(type(port) is int and 1<=port<=65535 and type(bytes_) is int and 0<=bytes_<=10**15 and type(count) is int and 1<=count<=10**7 and type(duration) in (int,float) and 0<duration<=86400 and proto in ('TCP','UDP','ICMP'),'Invalid network record')
    return {'source_ip':src,'destination_ip':dst,'destination_port':port,'protocol':proto,'bytes':bytes_,'connections':count,'duration_seconds':duration,'bad_port':port in (21,23,3389,445,4444,6667),'high_bytes':bytes_>100_000_000,'repeated':count>=30,'high_frequency':count/duration>=2,'public_to_private':not ipaddress.ip_address(src).is_private and ipaddress.ip_address(dst).is_private}
def apply_rules(c,kind,features):
    findings=[];score=0
    for rule in rows(c,'SELECT * FROM rules WHERE kind=? AND enabled=1',(kind,)):
        actual=features.get(rule['field']);expected=rule['value'];match=False
        if actual is not None:
            if rule['operator']=='eq':match=str(actual).lower()==expected.lower()
            elif rule['operator']=='gte':
                try:match=float(actual)>=float(expected)
                except (TypeError,ValueError):pass
            elif rule['operator']=='contains':match=expected.lower() in str(actual).lower()
        if match:score+=rule['points'];findings.append({'rule_id':rule['id'],'explanation':rule['explanation'],'points':rule['points'],'evidence':str(actual)[:120]})
    if not findings:findings.append({'rule_id':None,'explanation':'No configured rule matched; missing data does not establish safety','points':0,'evidence':'Limited to submitted metadata'})
    return min(100,score),findings
def save_analysis(c,kind,data,features,actor):
    score,findings=apply_rules(c,kind,features);sev=severity(score)
    source={'url':features.get('domain'),'email':features.get('sender_domain'),'network':features.get('source_ip')}[kind] or kind
    domain=features.get('domain') or (features.get('domains') or [None])[0]
    ip=features.get('source_ip'); user=data.get('user_ref');device=data.get('device')
    require(all(x is None or (isinstance(x,str) and len(x)<=250) for x in (user,device)),'Invalid user_ref or device')
    cur=c.execute('INSERT INTO telemetry(at,kind,source,domain,ip,user_ref,device,score,severity,summary,synthetic) VALUES(?,?,?,?,?,?,?,?,?,?,0)',(ts(),kind,source,domain,ip,user if isinstance(user,str) else None,device if isinstance(device,str) else None,score,sev,'; '.join(f['explanation'] for f in findings)[:500]))
    tid=cur.lastrowid
    c.execute('INSERT INTO analyses(at,kind,input_json,score,severity,findings_json,telemetry_id) VALUES(?,?,?,?,?,?,?)',(ts(),kind,json.dumps(data)[:40000],score,sev,json.dumps(findings),tid))
    audit(c,actor,'analyze_'+kind,f'telemetry {tid}; score {score}')
    return {'telemetry_id':tid,'score':score,'severity':sev,'findings':findings,'features':features}
def correlations(c):
    items=rows(c,'SELECT id,at,kind,domain,ip,user_ref,device,score FROM telemetry WHERE at>? ORDER BY at DESC LIMIT 500',(ts()-7*86400,))
    groups=defaultdict(list)
    for x in items:
        for field in ('domain','ip','user_ref','device'):
            if x[field]:groups[(field,x[field])].append(x)
    out=[]
    for (field,value),events in groups.items():
        if len(events)<2:continue
        events.sort(key=lambda x:x['at']);start=0;best=None
        for end,e in enumerate(events):
            while e['at']-events[start]['at']>86400:start+=1
            cluster=events[start:end+1]
            if len({x['kind'] for x in cluster})>=2:
                rank=(max(x['score'] for x in cluster),len(cluster))
                if best is None or rank>best[0]:best=(rank,cluster)
        if best:
            (top,_),cluster=best
            out.append({'field':field,'value':value,'event_ids':[x['id'] for x in cluster],'kinds':sorted({x['kind'] for x in cluster}),'max_score':top,'start':cluster[0]['at'],'end':cluster[-1]['at']})
    return sorted(out,key=lambda x:x['max_score'],reverse=True)[:100]

# ---------- FastAPI, sessions and policy enforcement ----------
app=FastAPI(title='CloudShield AI',docs_url=None,redoc_url=None,openapi_url=None)
@app.middleware('http')
async def protect(request:Request,call_next):
    host=request.headers.get('host','').split(':')[0].lower()
    if host not in ('127.0.0.1','localhost'):return JSONResponse({'error':'Invalid host'},403)
    if request.method in ('POST','PUT','PATCH','DELETE'):
        length=request.headers.get('content-length')
        if length and (not length.isdigit() or int(length)>MAX_BODY):return JSONResponse({'error':'Request too large'},413)
        origin=request.headers.get('origin')
        if origin and urllib.parse.urlsplit(origin).netloc!=request.headers.get('host'):return JSONResponse({'error':'Invalid origin'},403)
    response=await call_next(request)
    for k,v in {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; script-src 'sha256-"+SCRIPT_HASH+"'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'"}.items():response.headers[k]=v
    return response
@app.exception_handler(HTTPException)
async def error(request,exc):return JSONResponse({'error':exc.detail},exc.status_code)
async def bad_value(request,exc):return JSONResponse({'error':'Invalid input'},400)
for _type in (UnicodeError,OverflowError,RecursionError):app.exception_handler(_type)(bad_value)
async def payload(request):
    require(request.headers.get('content-type','').split(';')[0]=='application/json','Expected JSON')
    if request.url.path!='/api/login':  # reject anonymous callers before reading the body
        with conn() as c:auth(c,request)
    raw=bytearray()
    async for chunk in request.stream():
        raw+=chunk;require(len(raw)<=MAX_BODY,'Request too large',413)
    require(len(raw)>0,'Invalid body size')
    try:data=json.loads(raw)
    except Exception:raise HTTPException(400,'Invalid JSON')
    require(isinstance(data,dict),'Expected JSON object');return data

def auth(c,request,role='requester',mutate=False):
    token=request.cookies.get('cs_session','')
    require(len(token)<=128,'Unauthorized',401)
    r=one(c,'SELECT u.*,s.csrf,s.hash FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=? AND s.expires>? AND u.active=1',(hashlib.sha256(token.encode()).hexdigest(),ts()))
    require(r is not None,'Sign in required',401)
    require(ROLES[r['role']]>=ROLES[role],'Insufficient role',403)
    if mutate:require(hmac.compare_digest(request.headers.get('x-csrf-token',''),r['csrf']),'Invalid CSRF token',403)
    return r

def observed_risk(c,user,device_id):
    """Highest score of real (non-synthetic) telemetry about this user or their device in 24 hours."""
    d=one(c,'SELECT name FROM devices WHERE id=? AND owner_id=?',(device_id,user['id'])) if device_id else None
    r=one(c,'SELECT MAX(score) FROM telemetry WHERE synthetic=0 AND at>? AND (lower(user_ref)=? OR device=?)',(ts()-86400,user['email'],d['name'] if d else None))
    return r[0] or 0

def decision(c,user,device_id,resource_id,mfa_verified,risk):
    resource=one(c,'SELECT * FROM resources WHERE id=?',(resource_id,))
    require(resource is not None,'Resource not found',404)
    p=one(c,'SELECT * FROM policies WHERE resource_id=? AND enabled=1',(resource_id,))
    device=one(c,'SELECT * FROM devices WHERE id=? AND owner_id=?',(device_id,user['id'])) if device_id else None
    if not p:result,reason='DENY','No enabled policy'
    elif risk>p['max_risk']:result,reason='DENY','Risk exceeds policy threshold'
    elif ROLES[user['role']]<ROLES[p['min_role']]:result,reason='DENY','Role lacks resource permission'
    elif device_id and not device:result,reason='DENY','Device is not registered to this user'
    elif device and device['posture']=='blocked':result,reason='DENY','Device is blocked'
    elif p['trusted_device'] and not device:result,reason='DENY','Registered eligible device required'
    elif p['trusted_device'] and device['posture']!='trusted':result,reason='VERIFY','Device posture verification required'
    elif p['mfa'] and not mfa_verified:result,reason='VERIFY','MFA verification required'
    else:result,reason='ALLOW','Identity, role, device, MFA and risk policy satisfied'
    return result,reason,resource
@app.get('/')
def home():return HTMLResponse(HTML)
@app.post('/api/login')
async def login(request:Request):
    data=await payload(request);ip=request.client.host if request.client else 'local';FAILURES[ip]=[x for x in FAILURES[ip] if x>ts()-300]
    require(len(FAILURES[ip])<10,'Too many attempts; retry in five minutes',429)
    email=str(data.get('email','')).strip().lower()[:250];pw=data.get('password','')
    valid=isinstance(pw,str) and len(pw)<=1024
    with LOCK,conn() as c:
        u=one(c,'SELECT * FROM users WHERE email=? AND active=1',(email,))
        valid=password_ok(pw if valid else '',u['password_hash'] if u else DUMMY_HASH) and valid and u is not None
        if valid:
            token=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(32)
            old=request.cookies.get('cs_session','')
            c.execute('DELETE FROM sessions WHERE hash=? OR expires<?',(hashlib.sha256(old.encode()).hexdigest(),ts()))
            c.execute('INSERT INTO sessions VALUES(?,?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),u['id'],csrf,ts()+28800));audit(c,email,'login_success')
        else:audit(c,email or 'unknown','login_failed')  # committed before the error is raised
    if not valid:
        FAILURES[ip].append(ts());raise HTTPException(401,'Invalid email or password')
    FAILURES[ip]=[]
    r=JSONResponse({'ok':True});r.set_cookie('cs_session',token,httponly=True,samesite='strict',max_age=28800);return r
@app.post('/api/logout')
def logout(request:Request):
    with LOCK,conn() as c:
        u=auth(c,request,mutate=True);c.execute('DELETE FROM sessions WHERE hash=?',(u['hash'],));audit(c,u['email'],'logout')
    r=JSONResponse({'ok':True});r.delete_cookie('cs_session');return r
@app.get('/api/me')
def me(request:Request):
    with conn() as c:
        u=auth(c,request);return {'id':u['id'],'email':u['email'],'name':u['name'],'role':u['role'],'csrf':u['csrf']}
def visible_telemetry(c,user,limit):
    """Requesters see only events about themselves; analysts and administrators see all."""
    if user['role']=='requester':return rows(c,'SELECT * FROM telemetry WHERE lower(user_ref)=? ORDER BY id DESC LIMIT ?',(user['email'],limit))
    return rows(c,'SELECT * FROM telemetry ORDER BY id DESC LIMIT ?',(limit,))
@app.get('/api/summary')
def summary(request:Request):
    with conn() as c:
        u=auth(c,request)
        count=lambda q:one(c,q)[0]
        return {'users':count('SELECT COUNT(*) FROM users'),'devices':count('SELECT COUNT(*) FROM devices'),'resources':count('SELECT COUNT(*) FROM resources'),'telemetry':count('SELECT COUNT(*) FROM telemetry'),'incidents':count("SELECT COUNT(*) FROM incidents WHERE status!='Resolved'"),'decisions':count('SELECT COUNT(*) FROM decisions'),'severity':rows(c,'SELECT severity,COUNT(*) count FROM telemetry GROUP BY severity'),'recent':visible_telemetry(c,u,8)}
@app.get('/api/{name}')
def list_data(name:str,request:Request):
    queries={'analyses':('analyst','SELECT * FROM analyses ORDER BY id DESC LIMIT 100'),'incidents':('analyst','SELECT i.*,u.email assignee FROM incidents i LEFT JOIN users u ON i.assignee_id=u.id ORDER BY i.id DESC'),'users':('admin','SELECT id,email,name,role,active FROM users ORDER BY id'),'devices':('requester','SELECT d.*,u.email owner FROM devices d JOIN users u ON d.owner_id=u.id ORDER BY d.id DESC'),'resources':('requester','SELECT id,name,description,min_role FROM resources ORDER BY id'),'policies':('admin','SELECT p.*,r.name resource FROM policies p JOIN resources r ON p.resource_id=r.id ORDER BY p.id'),'rules':('admin','SELECT * FROM rules ORDER BY id'),'decisions':('requester','SELECT d.*,u.email user_email,r.name resource FROM decisions d JOIN users u ON u.id=d.user_id JOIN resources r ON r.id=d.resource_id ORDER BY d.id DESC LIMIT 200'),'audit':('admin','SELECT id,at,actor,action,details,prev_hash,chain_hash FROM audit ORDER BY id DESC LIMIT 200')}
    with conn() as c:
        if name=='correlations':auth(c,request,'analyst');return correlations(c)
        if name=='help':auth(c,request);return {'text':HELP}
        if name=='integrations':auth(c,request,'admin');return {'virustotal':bool(api_key(c,'virustotal')),'abuseipdb':bool(api_key(c,'abuseipdb'))}
        if name=='telemetry':return visible_telemetry(c,auth(c,request),300)
        require(name in queries,'Not found',404);role,q=queries[name];u=auth(c,request,role);result=rows(c,q)
        if name=='devices' and u['role']=='requester':result=[x for x in result if x['owner_id']==u['id']]
        if name=='decisions' and u['role']=='requester':result=[x for x in result if x['user_id']==u['id']]
        return result
@app.post('/api/analyze/{kind}')
async def analyze(kind:str,request:Request):
    data=await payload(request)
    with LOCK,conn() as c:
        u=auth(c,request,'analyst',True)
        if kind=='url':features=url_features(data.get('url'))
        elif kind=='email':features=email_features(data)
        elif kind=='network':features=network_features(data)
        else:raise HTTPException(404,'Unknown analyzer')
        return save_analysis(c,kind,data,features,u['email'])
@app.post('/api/network/batch')
async def network_batch(request:Request):
    data=await payload(request);records=data.get('records');require(isinstance(records,list) and 1<=len(records)<=500,'Send 1–500 records')
    with LOCK,conn() as c:
        u=auth(c,request,'analyst',True);results=[]
        for i,record in enumerate(records):
            require(isinstance(record,dict),f'Invalid record {i+1}')
            try:features=network_features(record)
            except HTTPException as e:raise HTTPException(400,f'Record {i+1}: {e.detail}')
            results.append(save_analysis(c,'network',record,features,u['email']))
        return {'processed':len(results),'results':results}
@app.post('/api/network/upload')
async def network_upload(request:Request):
    data=await payload(request);text=data.get('text');format_=data.get('format')
    require(isinstance(text,str) and 0<len(text)<=1_500_000 and format_ in ('csv','json'),'Invalid upload')
    try:
        records=json.loads(text) if format_=='json' else list(csv.DictReader(io.StringIO(text)))
    except (ValueError,csv.Error):raise HTTPException(400,'Invalid CSV or JSON file')
    require(isinstance(records,list) and 1<=len(records)<=500,'Send 1–500 records')
    for record in records:
        require(isinstance(record,dict),'Expected record objects')
        for field in ('destination_port','bytes','connections','duration_seconds'):
            if field in record and isinstance(record[field],str):
                try:record[field]=int(record[field]) if field!='duration_seconds' else float(record[field])
                except ValueError:raise HTTPException(400,'Invalid numeric field: '+field)
    with LOCK,conn() as c:
        u=auth(c,request,'analyst',True);results=[]
        for i,record in enumerate(records):
            try:features=network_features(record)
            except HTTPException as e:raise HTTPException(400,f'Record {i+1}: {e.detail}')
            results.append(save_analysis(c,'network',record,features,u['email']))
        return {'processed':len(results),'results':results}
@app.post('/api/incidents')
async def create_incident(request:Request):
    d=await payload(request);require(limited(d.get('title'),200) and isinstance(d.get('description',''),str) and len(d.get('description',''))<=5000 and d.get('severity') in SEVERITIES,'Invalid incident')
    evidence=d.get('evidence_ids',[]);require(isinstance(evidence,list) and len(evidence)<=100 and all(type(x) is int and x>0 for x in evidence),'Invalid evidence')
    with LOCK,conn() as c:
        u=auth(c,request,'analyst',True)
        for tid in evidence:require(one(c,'SELECT id FROM telemetry WHERE id=?',(tid,)),'Evidence not found',404)
        cur=c.execute('INSERT INTO incidents(created_at,updated_at,title,severity,status,description) VALUES(?,?,?,?,?,?)',(ts(),ts(),d['title'].strip(),d['severity'],'Open',d.get('description','')))
        iid=cur.lastrowid
        for tid in set(evidence):c.execute('INSERT INTO incident_evidence VALUES(?,?)',(iid,tid))
        c.execute('INSERT INTO incident_timeline(incident_id,at,actor,action,note) VALUES(?,?,?,?,?)',(iid,ts(),u['email'],'created',d.get('description','')[:1000]));audit(c,u['email'],'incident_created',str(iid));return {'id':iid}
@app.get('/api/incidents/{iid}')
def incident_detail(iid:int,request:Request):
    with conn() as c:
        auth(c,request,'analyst');r=one(c,'SELECT * FROM incidents WHERE id=?',(iid,));require(r,'Incident not found',404)
        return {'incident':dict(r),'evidence':rows(c,'SELECT t.* FROM telemetry t JOIN incident_evidence e ON e.telemetry_id=t.id WHERE e.incident_id=?',(iid,)),'timeline':rows(c,'SELECT * FROM incident_timeline WHERE incident_id=? ORDER BY id',(iid,))}
@app.post('/api/incidents/{iid}/update')
async def incident_update(iid:int,request:Request):
    d=await payload(request);action=d.get('action');note=d.get('note','');require(isinstance(note,str) and len(note)<=3000,'Invalid note')
    with LOCK,conn() as c:
        u=auth(c,request,'analyst',True);r=one(c,'SELECT * FROM incidents WHERE id=?',(iid,));require(r,'Incident not found',404)
        if action=='note':require(limited(note,3000),'Note required')
        elif action=='status':
            require(d.get('status') in ('Open','Investigating','Resolved'),'Invalid status')
            c.execute('UPDATE incidents SET status=?,updated_at=? WHERE id=?',(d['status'],ts(),iid));note=d['status']+' '+note
        elif action=='severity':
            require(d.get('severity') in SEVERITIES,'Invalid severity');c.execute('UPDATE incidents SET severity=?,updated_at=? WHERE id=?',(d['severity'],ts(),iid));note=d['severity']+' '+note
        elif action=='assign':
            require(type(d.get('user_id')) is int,'Invalid analyst');target=one(c,"SELECT id FROM users WHERE id=? AND role IN ('analyst','admin') AND active=1",(d.get('user_id'),));require(target,'Invalid analyst');c.execute('UPDATE incidents SET assignee_id=?,updated_at=? WHERE id=?',(target['id'],ts(),iid));note=f'Assigned to user {target["id"]}. '+note
        elif action=='false_positive':
            require(type(d.get('value')) is bool,'Invalid value');c.execute('UPDATE incidents SET false_positive=?,updated_at=? WHERE id=?',(int(d['value']),ts(),iid));note=f'False positive: {d["value"]}. '+note
        elif action=='evidence':
            tid=d.get('telemetry_id');require(type(tid) is int and one(c,'SELECT id FROM telemetry WHERE id=?',(tid,)),'Evidence not found');c.execute('INSERT OR IGNORE INTO incident_evidence VALUES(?,?)',(iid,tid));note=f'Linked telemetry {tid}. '+note
        else:raise HTTPException(400,'Unknown action')
        c.execute('INSERT INTO incident_timeline(incident_id,at,actor,action,note) VALUES(?,?,?,?,?)',(iid,ts(),u['email'],action,note));audit(c,u['email'],'incident_'+action,str(iid));return {'ok':True}
@app.post('/api/devices')
async def add_device(request:Request):
    d=await payload(request);require(limited(d.get('name'),120) and d.get('posture') in ('trusted','untrusted','blocked'),'Invalid device')
    with LOCK,conn() as c:
        u=auth(c,request,'admin',True);owner=d.get('owner_id',u['id']);require(type(owner) is int and one(c,'SELECT id FROM users WHERE id=? AND active=1',(owner,)),'Invalid owner')
        cur=c.execute('INSERT INTO devices(name,owner_id,posture,registered_at) VALUES(?,?,?,?)',(d['name'],owner,d['posture'],ts()));audit(c,u['email'],'device_registered',str(cur.lastrowid));return {'id':cur.lastrowid}
@app.post('/api/devices/{did}/posture')
async def device_posture(did:int,request:Request):
    d=await payload(request);require(d.get('posture') in ('trusted','untrusted','blocked'),'Invalid posture')
    with LOCK,conn() as c:
        u=auth(c,request,'admin',True);cur=c.execute('UPDATE devices SET posture=? WHERE id=?',(d['posture'],did));require(cur.rowcount,'Device not found',404);audit(c,u['email'],'device_posture_changed',str(did));return {'ok':True}
@app.post('/api/users')
async def add_user(request:Request):
    d=await payload(request);email=str(d.get('email','')).lower().strip();pw=d.get('password');role=d.get('role')
    require(limited(email,250) and re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email) and limited(d.get('name'),120) and isinstance(role,str) and role in ROLES and isinstance(pw,str) and not password_problem(pw),'Invalid user or password (minimum 12 characters)')
    with LOCK,conn() as c:
        u=auth(c,request,'admin',True)
        try:cur=c.execute('INSERT INTO users(email,name,role,password_hash,otp_secret) VALUES(?,?,?,?,?)',(email,d['name'],role,password_hash(pw),''))
        except sqlite3.IntegrityError:raise HTTPException(409,'Email already exists')
        audit(c,u['email'],'user_created',email);return {'id':cur.lastrowid}
@app.post('/api/policies/{pid}')
async def update_policy(pid:int,request:Request):
    d=await payload(request);require(isinstance(d.get('min_role'),str) and d['min_role'] in ROLES and type(d.get('trusted_device')) is bool and type(d.get('mfa')) is bool and type(d.get('enabled')) is bool and type(d.get('max_risk')) is int and 0<=d['max_risk']<=100,'Invalid policy')
    with LOCK,conn() as c:
        u=auth(c,request,'admin',True);cur=c.execute('UPDATE policies SET min_role=?,trusted_device=?,mfa=?,max_risk=?,enabled=? WHERE id=?',(d['min_role'],int(d['trusted_device']),int(d['mfa']),d['max_risk'],int(d['enabled']),pid));require(cur.rowcount,'Policy not found',404);audit(c,u['email'],'policy_changed',str(pid));return {'ok':True}
@app.post('/api/rules')
async def add_rule(request:Request):
    d=await payload(request);allowed={'url':{'is_ip','scheme','punycode','shortener','suspicious_words','subdomains','suspicious_chars'},'email':{'reply_mismatch','credential_request','urgent_payment','bad_links','header_mismatch','risky_attachment'},'network':{'bad_port','high_bytes','repeated','high_frequency','public_to_private'}}
    kind=d.get('kind');require(isinstance(kind,str) and kind in allowed and isinstance(d.get('field'),str) and d['field'] in allowed[kind] and d.get('operator') in ('eq','gte','contains') and limited(d.get('value'),80) and type(d.get('points')) is int and 0<=d['points']<=100 and limited(d.get('explanation'),250),'Invalid rule')
    with LOCK,conn() as c:
        u=auth(c,request,'admin',True);cur=c.execute('INSERT INTO rules(kind,field,operator,value,points,explanation,enabled) VALUES(?,?,?,?,?,?,1)',(kind,d['field'],d['operator'],d['value'],d['points'],d['explanation']));audit(c,u['email'],'rule_created',str(cur.lastrowid));return {'id':cur.lastrowid}
@app.post('/api/rules/{rid}/toggle')
async def toggle_rule(rid:int,request:Request):
    d=await payload(request);require(type(d.get('enabled')) is bool,'Invalid setting')
    with LOCK,conn() as c:
        u=auth(c,request,'admin',True);cur=c.execute('UPDATE rules SET enabled=? WHERE id=?',(int(d['enabled']),rid));require(cur.rowcount,'Rule not found',404);audit(c,u['email'],'rule_toggled',str(rid));return {'ok':True}
@app.post('/api/access')
async def access(request:Request):
    d=await payload(request);rid=d.get('resource_id');did=d.get('device_id');risk=d.get('risk',0);code=d.get('otp','')
    require(type(rid) is int and (did is None or type(did) is int) and type(risk) is int and 0<=risk<=100 and isinstance(code,str) and len(code)<=6,'Invalid access request')
    with LOCK,conn() as c:
        u=auth(c,request,mutate=True)
        risk=max(risk,observed_risk(c,u,did))  # the client may raise risk, never lower it
        result,reason,resource=decision(c,u,did,rid,verify_otp(c,u,code),risk)
        if reason=='MFA verification required' and not u['otp_secret']:reason='MFA is not enrolled for this account'
        cur=c.execute('INSERT INTO decisions(at,user_id,device_id,resource_id,decision,reason,risk) VALUES(?,?,?,?,?,?,?)',(ts(),u['id'],did,rid,result,reason,risk));audit(c,u['email'],'access_'+result.lower(),f'{resource["name"]}; {reason}')
        # The PEP returns protected content only for an actual ALLOW decision.
        return {'decision':result,'reason':reason,'risk':risk,'decision_id':cur.lastrowid,'resource':resource['name'],'content':resource['content'] if result=='ALLOW' else None}
def api_key(c,provider):
    return env({'virustotal':'VIRUSTOTAL_API_KEY','abuseipdb':'ABUSEIPDB_API_KEY'}[provider]) or config(c,provider+'_key')
@app.post('/api/integrations')
async def integration_settings(request:Request):
    d=await payload(request);provider=d.get('provider');key=d.get('api_key')
    require(provider in ('virustotal','abuseipdb') and isinstance(key,str) and len(key)<=500,'Invalid integration')
    with LOCK,conn() as c:
        u=auth(c,request,'admin',True)
        c.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(provider+'_key',key.strip()));audit(c,u['email'],'integration_configured',provider);return {'enabled':bool(key.strip())}
@app.post('/api/integrations/check')
async def integration_check(request:Request):
    d=await payload(request);provider=d.get('provider');target=d.get('target')
    require(provider in ('virustotal','abuseipdb') and limited(target,2048),'Invalid lookup')
    with conn() as c:
        u=auth(c,request,'analyst',True);key=api_key(c,provider)
    require(key,'Integration is not configured',400)
    try:
        if provider=='virustotal':
            f=url_features(target);domain=f['domain'];url='https://www.virustotal.com/api/v3/domains/'+urllib.parse.quote(domain,safe='');headers={'x-apikey':key}
        else:
            ip=valid_ip(target);url='https://api.abuseipdb.com/api/v2/check?'+urllib.parse.urlencode({'ipAddress':ip,'maxAgeInDays':90});headers={'Key':key,'Accept':'application/json'}
        with urllib.request.urlopen(urllib.request.Request(url,headers=headers),timeout=5) as r:result=json.loads(r.read(100000))
        if provider=='virustotal':data=result.get('data',{}).get('attributes',{}).get('last_analysis_stats',{})
        else:data=result.get('data',{})
        with LOCK,conn() as c:audit(c,u['email'],'integration_lookup',provider+' '+target[:100])
        return {'provider':provider,'result':data,'note':'External reputation data; local analysis remains independent'}
    except Exception as e:return {'provider':provider,'error':'External lookup unavailable: '+type(e).__name__,'note':'Local analysis remains available'}

# ---------- Embedded responsive website ----------
HTML=r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CloudShield AI</title><style>
:root{font-family:Inter,ui-sans-serif,system-ui,Arial;color:#e9f1ff;background:#090f1b;color-scheme:dark}*{box-sizing:border-box}body{margin:0}button,input,select,textarea{font:inherit}button{background:#4a80f2;color:white;border:0;border-radius:8px;padding:9px 13px;cursor:pointer;font-weight:650}button:hover{background:#70a0ff}button.sub{background:#203451}input,textarea,select{background:#0b1729;border:1px solid #354966;border-radius:8px;color:#e9f1ff;padding:9px;max-width:100%}textarea{min-height:95px}label{display:grid;gap:5px;color:#9eb1ce;font-size:13px}h1,h2,h3{margin:0 0 12px}h2{font-size:19px}.muted{color:#98abc9}.tiny{font-size:12px}.layout{display:grid;grid-template-columns:230px 1fr;min-height:100vh}.sidebar{background:#101c30;border-right:1px solid #283c5c;padding:20px;max-height:100vh;overflow:auto;position:sticky;top:0}.brand{font-size:23px;font-weight:850;margin-bottom:25px}.brand b{color:#69d3e9}.sidebar button{display:block;width:100%;text-align:left;background:transparent;color:#a8bdd8;margin:2px 0}.sidebar button.active,.sidebar button:hover{background:#23436e;color:white}.main{padding:27px;min-width:0}.top{display:flex;justify-content:space-between;align-items:center;gap:15px;flex-wrap:wrap;margin-bottom:25px}.panel,.card{background:#132039;border:1px solid #2b405d;border-radius:14px;padding:18px;margin:13px 0}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.number{font-size:29px;font-weight:800;margin-top:7px}.form{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;max-width:900px}.form .wide{grid-column:1/-1}.form button{width:max-content}.scroll{overflow:auto}table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:9px;border-bottom:1px solid #2c3e59;vertical-align:top}th{color:#a9bcd6}.pill{display:inline-block;border-radius:20px;padding:4px 8px;background:#274565;font-size:12px}.High,.Critical,.DENY{background:#653044;color:#ffc4ce}.Medium,.VERIFY{background:#684d27;color:#ffe0a4}.Low,.ALLOW{background:#205b4c;color:#b0f3d6}pre{white-space:pre-wrap;word-break:break-word;background:#0b1729;border-radius:9px;padding:15px;font-size:12px}#login{max-width:440px;margin:10vh auto;padding:28px}#login input{width:100%;margin:5px 0 12px}#login button{width:100%}.hidden{display:none!important}#msg{position:fixed;right:16px;bottom:16px;max-width:330px;padding:12px;border-radius:9px;background:#214967;display:none;z-index:5}.danger{background:#673043!important}.bar{height:10px;background:#223954;border-radius:10px;overflow:hidden}.bar span{display:block;height:100%;background:#62b7e6}@media(max-width:850px){.layout{grid-template-columns:1fr}.sidebar{position:static;max-height:none}.sidebar nav{display:flex;overflow:auto}.sidebar button{white-space:nowrap;width:auto}.cards{grid-template-columns:repeat(2,1fr)}}@media(max-width:550px){.main{padding:14px}.form,.cards{grid-template-columns:1fr}}
</style></head><body><section id="login" class="panel"><div class="brand">☁ CloudShield <b>AI</b></div><p class="muted">Local cybersecurity prototype</p><form id="loginform" method="post"><label>Email<input name="email" type="email" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><button>Sign in</button></form><p class="muted tiny">Use the administrator password chosen at first run.</p></section><div id="shell" class="layout hidden"><aside class="sidebar"><div class="brand">☁ CloudShield <b>AI</b></div><nav id="nav"></nav></aside><main class="main"><header class="top"><div><h1 id="title">Overview</h1><div id="subtitle" class="muted"></div></div><div><span id="identity" class="muted"></span> <button id="logout" class="sub">Sign out</button></div></header><div id="content"></div></main></div><div id="msg"></div><script>
const pages=['Overview','Telemetry','URL Analysis','Email Analysis','Network Analysis','Threat Correlations','Incidents','Users','Devices','Protected Resources','Zero Trust Access','Security Policies','Integrations','Audit Logs','Settings'];let csrf='',me=null,page='Overview';const $=s=>document.querySelector(s);const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));const date=x=>x?new Date(x*1000).toLocaleString():'—';const pill=x=>`<span class="pill ${esc(x)}">${esc(x)}</span>`;
function msg(s,bad=false){let m=$('#msg');m.textContent=s;m.className=bad?'danger':'';m.style.display='block';setTimeout(()=>m.style.display='none',5000)}
async function api(path,method='GET',body){let r=await fetch('/api/'+path,{method,headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body===undefined?undefined:JSON.stringify(body)});let j=await r.json().catch(()=>({error:'Invalid server response'}));if(!r.ok)throw Error(j.error||'Request failed');return j}
function table(head,items,fn){return `<div class="scroll"><table><thead><tr>${head.map(esc).map(x=>`<th>${x}</th>`).join('')}</tr></thead><tbody>${items.map(fn).join('')||`<tr><td colspan="${head.length}" class="muted">No records</td></tr>`}</tbody></table></div>`}
function panel(s){return `<div class="panel">${s}</div>`}function val(form){return Object.fromEntries(new FormData(form))}function bool(x){return x==='true'||x===true}function bindForm(id,fn){$('#'+id).onsubmit=async e=>{e.preventDefault();try{await fn(val(e.target));msg('Completed')}catch(x){msg(x.message,true)}}}function out(x){$('#result').innerHTML='<pre>'+esc(JSON.stringify(x,null,2))+'</pre>'}
async function boot(){try{me=await api('me');csrf=me.csrf;$('#identity').textContent=me.email+' · '+me.role;$('#login').classList.add('hidden');$('#shell').classList.remove('hidden');render()}catch{$('#login').classList.remove('hidden');$('#shell').classList.add('hidden')}}
$('#loginform').onsubmit=async e=>{e.preventDefault();try{await api('login','POST',val(e.target));boot()}catch(x){msg(x.message,true)}};$('#logout').onclick=async()=>{try{await api('logout','POST',{})}catch{}csrf='';boot()};
async function render(){let nav=$('#nav');nav.innerHTML=pages.map(p=>`<button data-page="${p}" class="${p===page?'active':''}">${p}</button>`).join('');nav.querySelectorAll('button').forEach(b=>b.onclick=()=>{page=b.dataset.page;render()});$('#title').textContent=page;$('#subtitle').textContent='CloudShield AI · '+(me?.role||'');let v=$('#content');v.innerHTML='<p class="muted">Loading…</p>';try{
if(page==='Overview'){let s=await api('summary');v.innerHTML=`<div class="cards">${[['Telemetry',s.telemetry],['Open incidents',s.incidents],['Devices',s.devices],['Access decisions',s.decisions]].map(([k,n])=>`<div class="card"><div class="muted">${k}</div><div class="number">${n}</div></div>`).join('')}</div>${panel(`<h2>Severity distribution</h2>${['Low','Medium','High','Critical'].map(k=>{let n=s.severity.find(x=>x.severity===k)?.count||0;return `<p>${k} ${n}</p><div class="bar"><span style="width:${Math.min(100,n/Math.max(1,s.telemetry)*100)}%"></span></div>`}).join('')}`)}${panel('<h2>Recent telemetry</h2>'+table(['Time','Kind','Source','Risk','Severity'],s.recent,x=>`<tr><td>${date(x.at)}</td><td>${esc(x.kind)}</td><td>${esc(x.source)}</td><td>${x.score}</td><td>${pill(x.severity)}</td></tr>`))}`}
if(page==='Telemetry'){let a=await api('telemetry');v.innerHTML=panel('<h2>Saved security events</h2>'+table(['ID','Time','Kind','Source','Domain / IP','Risk','Severity','Summary','Dataset'],a,x=>`<tr><td>${x.id}</td><td>${date(x.at)}</td><td>${esc(x.kind)}</td><td>${esc(x.source)}</td><td>${esc(x.domain||x.ip)}</td><td>${x.score}</td><td>${pill(x.severity)}</td><td>${esc(x.summary)}</td><td>${x.synthetic?'Synthetic demo':'Submitted'}</td></tr>`))}
if(page==='URL Analysis'){v.innerHTML=panel(`<h2>Analyze a URL safely</h2><p class="muted">The URL is parsed locally and is never visited.</p><form id="urlform" class="form"><label class="wide">URL<input name="url" type="url" placeholder="https://example.com/login" required></label><button>Analyze URL</button></form><div id="result"></div>`);bindForm('urlform',async d=>out(await api('analyze/url','POST',d)))}
if(page==='Email Analysis'){v.innerHTML=panel(`<h2>Analyze email metadata and content</h2><form id="emailform" class="form"><label>Sender<input name="sender" type="email" required></label><label>Reply-To<input name="reply_to" type="email"></label><label>Return-Path<input name="return_path" type="email"></label><label>Subject<input name="subject"></label><label class="wide">Body<textarea name="body"></textarea></label><label class="wide">Attachment names, comma separated<input name="attachment_names" placeholder="invoice.pdf, script.js"></label><button>Analyze email</button></form><div id="result"></div>`);bindForm('emailform',async d=>{d.attachments=d.attachment_names.split(',').map(x=>x.trim()).filter(Boolean).map(name=>({name,size:0}));delete d.attachment_names;out(await api('analyze/email','POST',d))})}
if(page==='Network Analysis'){v.innerHTML=panel(`<h2>Manual network record</h2><form id="netform" class="form"><label>Source IP<input name="source_ip" required placeholder="192.0.2.10"></label><label>Destination IP<input name="destination_ip" required placeholder="10.0.0.5"></label><label>Destination port<input name="destination_port" type="number" required value="443"></label><label>Protocol<select name="protocol"><option>TCP</option><option>UDP</option><option>ICMP</option></select></label><label>Bytes<input name="bytes" type="number" value="1000"></label><label>Connections<input name="connections" type="number" value="1"></label><label>Duration seconds<input name="duration_seconds" type="number" value="60"></label><button>Analyze record</button></form><div id="result"></div>`)+panel(`<h2>CSV / JSON batch upload</h2><p class="muted tiny">CSV headers: source_ip,destination_ip,destination_port,protocol,bytes,connections,duration_seconds. JSON: array of records. Maximum 500 records or 2 MB.</p><input id="netfile" type="file" accept=".csv,.json,text/csv,application/json"><button id="upload">Analyze file</button><div id="batchresult"></div>`);bindForm('netform',async d=>{for(let k of ['destination_port','bytes','connections','duration_seconds'])d[k]=Number(d[k]);out(await api('analyze/network','POST',d))});$('#upload').onclick=async()=>{try{let f=$('#netfile').files[0];if(!f||f.size>2e6)throw Error('Choose a CSV/JSON file under 2 MB');let text=await f.text();let format=f.name.toLowerCase().endsWith('.json')?'json':'csv';let r=await api('network/upload','POST',{text,format});$('#batchresult').innerHTML=`<pre>${esc(JSON.stringify(r,null,2))}</pre>`;msg('Processed '+r.processed+' records')}catch(e){msg(e.message,true)}}}
if(page==='Threat Correlations'){let a=await api('correlations');v.innerHTML=panel('<h2>Events sharing an indicator within 24 hours</h2>'+table(['Indicator','Value','Kinds','Event IDs','Max risk','Window'],a,x=>`<tr><td>${esc(x.field)}</td><td>${esc(x.value)}</td><td>${esc(x.kinds.join(', '))}</td><td>${esc(x.event_ids.join(', '))}</td><td>${x.max_score}</td><td>${date(x.start)} – ${date(x.end)}</td></tr>`))}
if(page==='Incidents'){let a=await api('incidents');v.innerHTML=panel(`<h2>Create incident</h2><form id="incidentform" class="form"><label>Title<input name="title" required></label><label>Severity<select name="severity">${['Low','Medium','High','Critical'].map(x=>`<option>${x}</option>`).join('')}</select></label><label class="wide">Description<textarea name="description"></textarea></label><label>Evidence telemetry IDs, comma separated<input name="evidence"></label><button>Create incident</button></form>`)+panel('<h2>Investigation queue</h2>'+table(['ID','Title','Severity','Status','Assignee','Actions'],a,x=>`<tr><td>${x.id}</td><td>${esc(x.title)}</td><td>${pill(x.severity)}</td><td>${pill(x.status)}</td><td>${esc(x.assignee||'Unassigned')}</td><td><button data-inc="${x.id}" class="sub">Investigate</button></td></tr>`));bindForm('incidentform',async d=>{d.evidence_ids=d.evidence.split(',').map(x=>Number(x.trim())).filter(Boolean);delete d.evidence;await api('incidents','POST',d)});v.querySelectorAll('[data-inc]').forEach(b=>b.onclick=()=>incident(b.dataset.inc))}
if(page==='Users'){let a=await api('users');v.innerHTML=panel('<h2>Users and roles</h2>'+table(['ID','Name','Email','Role','Active'],a,x=>`<tr><td>${x.id}</td><td>${esc(x.name)}</td><td>${esc(x.email)}</td><td>${esc(x.role)}</td><td>${x.active?'Yes':'No'}</td></tr>`))+panel(`<h2>Add user</h2><form id="userform" class="form"><label>Name<input name="name" required></label><label>Email<input type="email" name="email" required></label><label>Role<select name="role"><option value="requester">Access Requester</option><option value="analyst">SOC Analyst</option><option value="admin">Security Administrator</option></select></label><label>Initial password<input name="password" type="password" minlength="12" required></label><button>Create user</button></form><div id="result"></div>`);bindForm('userform',async d=>out(await api('users','POST',d)))}
if(page==='Devices'){let a=await api('devices'),users=me.role==='admin'?await api('users'):[];v.innerHTML=panel('<h2>Registered devices</h2>'+table(['ID','Name','Owner','Posture','Registered','Update'],a,x=>`<tr><td>${x.id}</td><td>${esc(x.name)}</td><td>${esc(x.owner)}</td><td>${pill(x.posture)}</td><td>${me.role==='admin'?`<select data-posture="${x.id}"><option ${x.posture==='trusted'?'selected':''}>trusted</option><option ${x.posture==='untrusted'?'selected':''}>untrusted</option><option ${x.posture==='blocked'?'selected':''}>blocked</option></select>`:''}</td><td>${date(x.registered_at)}</td></tr>`))+(me.role==='admin'?panel(`<h2>Register device</h2><form id="deviceform" class="form"><label>Name<input name="name" required></label><label>Owner<select name="owner_id">${users.map(x=>`<option value="${x.id}">${esc(x.email)}</option>`).join('')}</select></label><label>Posture<select name="posture"><option>trusted</option><option>untrusted</option><option>blocked</option></select></label><button>Register</button></form>`):'');if(me.role==='admin'){bindForm('deviceform',async d=>{d.owner_id=Number(d.owner_id);await api('devices','POST',d)});v.querySelectorAll('[data-posture]').forEach(x=>x.onchange=async()=>{try{await api('devices/'+x.dataset.posture+'/posture','POST',{posture:x.value});msg('Posture updated');render()}catch(e){msg(e.message,true)}})}}
if(page==='Protected Resources'){let a=await api('resources');v.innerHTML=panel('<h2>Demonstration resources</h2><p class="muted">Content is available only through the Zero Trust Access page after server-side ALLOW.</p>'+table(['ID','Name','Description','Minimum role'],a,x=>`<tr><td>${x.id}</td><td>${esc(x.name)}</td><td>${esc(x.description)}</td><td>${esc(x.min_role)}</td></tr>`))}
if(page==='Zero Trust Access'){let resources=await api('resources'),devices=await api('devices'),decisions=await api('decisions');const history=rows=>table(['Time','User','Resource','Device','Decision','Reason'],rows,x=>`<tr><td>${date(x.at)}</td><td>${esc(x.user_email)}</td><td>${esc(x.resource)}</td><td>${x.device_id||'—'}</td><td>${pill(x.decision)}</td><td>${esc(x.reason)}</td></tr>`);v.innerHTML=panel(`<h2>Request protected content</h2><form id="accessform" class="form"><label>Resource<select name="resource_id">${resources.map(x=>`<option value="${x.id}">${esc(x.name)}</option>`).join('')}</select></label><label>Registered device<select name="device_id"><option value="">No device</option>${devices.map(x=>`<option value="${x.id}">${esc(x.name)} (${esc(x.posture)})</option>`).join('')}</select></label><label>Authenticator code<input name="otp" inputmode="numeric" maxlength="6" placeholder="Leave blank to see VERIFY"></label><label>Extra risk 0–100 (can only raise the server value)<input type="number" name="risk" value="10" min="0" max="100"></label><button>Evaluate and request</button></form><div id="result"></div>`)+panel('<h2>Access decisions</h2><div id="history">'+history(decisions)+'</div>');bindForm('accessform',async d=>{d.resource_id=Number(d.resource_id);d.device_id=d.device_id?Number(d.device_id):null;d.risk=Number(d.risk);out(await api('access','POST',d));$('#history').innerHTML=history(await api('decisions'))})}
if(page==='Security Policies'){let p=await api('policies'),rules=await api('rules');v.innerHTML=panel('<h2>Access policies</h2>'+table(['Resource','Role','Trusted device','MFA','Maximum risk','Enabled','Action'],p,x=>`<tr><td>${esc(x.resource)}</td><td><select id="role${x.id}">${['requester','analyst','admin'].map(r=>`<option ${x.min_role===r?'selected':''}>${r}</option>`).join('')}</select></td><td><input id="trust${x.id}" type="checkbox" ${x.trusted_device?'checked':''}></td><td><input id="mfa${x.id}" type="checkbox" ${x.mfa?'checked':''}></td><td><input id="risk${x.id}" type="number" min="0" max="100" value="${x.max_risk}" style="width:70px"></td><td><input id="enabled${x.id}" type="checkbox" ${x.enabled?'checked':''}></td><td><button data-pol="${x.id}">Save</button></td></tr>`))+panel('<h2>Detection rules</h2>'+table(['ID','Kind','Field','Match','Points','Explanation','Enabled'],rules,x=>`<tr><td>${x.id}</td><td>${x.kind}</td><td>${esc(x.field)}</td><td>${esc(x.operator)} ${esc(x.value)}</td><td>${x.points}</td><td>${esc(x.explanation)}</td><td><input type="checkbox" data-rule="${x.id}" ${x.enabled?'checked':''}></td></tr>`))+panel(`<h2>Add detection rule</h2><form id="ruleform" class="form"><label>Kind<select name="kind"><option>url</option><option>email</option><option>network</option></select></label><label>Field<input name="field" placeholder="is_ip, bad_links, repeated" required></label><label>Operator<select name="operator"><option>eq</option><option>gte</option><option>contains</option></select></label><label>Value<input name="value" required></label><label>Points<input name="points" type="number" min="0" max="100" required></label><label>Explanation<input name="explanation" required></label><button>Add rule</button></form>`);v.querySelectorAll('[data-pol]').forEach(b=>b.onclick=async()=>{let id=b.dataset.pol;try{await api('policies/'+id,'POST',{min_role:$('#role'+id).value,trusted_device:$('#trust'+id).checked,mfa:$('#mfa'+id).checked,max_risk:Number($('#risk'+id).value),enabled:$('#enabled'+id).checked});msg('Policy saved')}catch(e){msg(e.message,true)}});v.querySelectorAll('[data-rule]').forEach(b=>b.onchange=async()=>{try{await api('rules/'+b.dataset.rule+'/toggle','POST',{enabled:b.checked});msg('Rule updated')}catch(e){msg(e.message,true)}});bindForm('ruleform',async d=>{d.points=Number(d.points);await api('rules','POST',d)})}
if(page==='Integrations'){let x=await api('integrations');v.innerHTML=panel(`<h2>Optional reputation services</h2><p class="muted">Environment variables are preferred. Keys saved here are stored unencrypted in the local database. A lookup sends the domain or IP to the provider.</p><p>VirusTotal: ${pill(x.virustotal?'Configured':'Off')} · AbuseIPDB: ${pill(x.abuseipdb?'Configured':'Off')}</p><form id="integrationsform" class="form"><label>Provider<select name="provider"><option>virustotal</option><option>abuseipdb</option></select></label><label>API key (blank disables)<input name="api_key" type="password"></label><button>Save key</button></form>`)+panel(`<h2>Look up reputation</h2><form id="lookupform" class="form"><label>Provider<select name="provider"><option>virustotal</option><option>abuseipdb</option></select></label><label>Domain URL or IP<input name="target" required></label><button>Check</button></form><div id="result"></div>`);bindForm('integrationsform',async d=>await api('integrations','POST',d));bindForm('lookupform',async d=>out(await api('integrations/check','POST',d)))}
if(page==='Audit Logs'){let a=await api('audit');v.innerHTML=panel('<h2>Append-only audit history</h2><p class="muted tiny">Tamper-evident against ordinary edits only; someone with access to the database file can rebuild it.</p><p class="muted">Database triggers reject updates and deletes; each entry includes a hash of the previous entry.</p>'+table(['Time','Actor','Action','Details','Chain hash'],a,x=>`<tr><td>${date(x.at)}</td><td>${esc(x.actor)}</td><td>${esc(x.action)}</td><td>${esc(x.details)}</td><td class="tiny">${esc(x.chain_hash.slice(0,16))}…</td></tr>`))}
if(page==='Settings'){let h=await api('help');v.innerHTML=panel(`<h2>Help and demonstration workflow</h2><pre>${esc(h.text)}</pre><p>Run automated checks in a terminal: <code>python CloudShield.py --test</code></p><p>Database location: next to CloudShield.py. This is a localhost prototype and does not enforce an enterprise network.</p>`)}
}catch(e){v.innerHTML=panel(`<p class="danger" style="padding:12px;border-radius:8px">${esc(e.message)}</p>`)}}
async function incident(id){try{let d=await api('incidents/'+id);let x=d.incident;$('#content').innerHTML=panel(`<button id="back" class="sub">← Incidents</button><h2>${esc(x.title)} · ${pill(x.severity)} ${pill(x.status)}</h2><p>${esc(x.description)}</p><p>False positive: ${x.false_positive?'Yes':'No'}</p><form id="updateform" class="form"><label>Action<select name="action"><option>note</option><option>status</option><option>severity</option><option>assign</option><option>false_positive</option><option>evidence</option></select></label><label>Status<select name="status"><option>Open</option><option>Investigating</option><option>Resolved</option></select></label><label>Severity<select name="severity">${['Low','Medium','High','Critical'].map(z=>`<option>${z}</option>`).join('')}</select></label><label>Analyst user ID<input name="user_id" type="number"></label><label>False positive<select name="value"><option value="true">Yes</option><option value="false">No</option></select></label><label>Telemetry ID<input name="telemetry_id" type="number"></label><label class="wide">Investigation note<textarea name="note"></textarea></label><button>Save action</button></form>`)+panel('<h2>Evidence</h2>'+table(['ID','Time','Kind','Source','Score'],d.evidence,y=>`<tr><td>${y.id}</td><td>${date(y.at)}</td><td>${y.kind}</td><td>${esc(y.source)}</td><td>${y.score}</td></tr>`))+panel('<h2>Timeline</h2>'+table(['Time','Actor','Action','Note'],d.timeline,y=>`<tr><td>${date(y.at)}</td><td>${esc(y.actor)}</td><td>${esc(y.action)}</td><td>${esc(y.note)}</td></tr>`));$('#back').onclick=render;bindForm('updateform',async f=>{f.user_id=Number(f.user_id);f.telemetry_id=Number(f.telemetry_id);f.value=bool(f.value);await api('incidents/'+id+'/update','POST',f);incident(id)})}catch(e){msg(e.message,true)}}
boot();
</script></body></html>'''

SCRIPT_HASH=base64.b64encode(hashlib.sha256(HTML.split('<script>')[1].split('</script>')[0].encode()).digest()).decode()

# ---------- Self-tests and launcher ----------
def _selftest_inner(password):
    results=[]
    def check(name,condition):
        results.append(bool(condition));print(('PASS  ' if condition else 'FAIL  ')+name)
    url=url_features('http://192.0.2.1/login')
    net=network_features({'source_ip':'198.51.100.1','destination_ip':'10.0.0.1','destination_port':445,'protocol':'TCP','bytes':200000000,'connections':100,'duration_seconds':10})
    mail=email_features({'sender':'a@example.com','reply_to':'b@other.com','subject':'Urgent payment','body':'Send password now','attachments':[{'name':'script.js','size':42}]})
    check('URL analyzer detects IP-address URL',url['is_ip'])
    check('email analyzer detects risky attachment and reply mismatch',mail['risky_attachment'] and mail['reply_mismatch'])
    check('email words match whole words only',not email_features({'sender':'a@example.com','subject':'Designing a hotpot','body':''})['credential_request'])
    check('network analyzer detects high frequency',net['high_frequency'])
    rfc='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'  # RFC 6238 SHA-1 test key
    check('TOTP matches RFC 6238 vectors',[totp_code(rfc,t//30) for t in (59,1111111109,1234567890)]==['287082','081804','005924'])
    check('TOTP rejects a reused time step',totp_match(rfc,'287082',0,59)==1 and totp_match(rfc,'287082',1,59) is None)
    with LOCK,conn() as c:
        check('URL risk score applies rules',apply_rules(c,'url',url)[0]>=30)
        check('risk scores stay within 0-100',all(0<=apply_rules(c,k,f)[0]<=100 for k,f in (('url',url),('email',mail),('network',net))))
        demo=[x for x in correlations(c) if x['field']=='user_ref']
        check('correlation keeps every related event',demo and len(demo[0]['event_ids'])==4)
        admin=one(c,'SELECT * FROM users WHERE id=1')
        rid=one(c,"SELECT id FROM resources WHERE name='Demo Vault'")[0];did=one(c,"SELECT id FROM devices WHERE name='Admin laptop'")[0]
        check('password verification',password_ok(password,admin['password_hash']) and not password_ok('wrong',admin['password_hash']))
        check('Zero Trust ALLOW',decision(c,admin,did,rid,True,10)[0]=='ALLOW')
        check('Zero Trust VERIFY without MFA',decision(c,admin,did,rid,False,10)[0]=='VERIFY')
        check('Zero Trust DENY on high risk',decision(c,admin,did,rid,True,90)[0]=='DENY')
        check('Zero Trust DENY for requester role',decision(c,one(c,'SELECT * FROM users WHERE id=3'),None,rid,True,0)[0]=='DENY')
        c.execute("UPDATE devices SET posture='blocked' WHERE id=?",(did,))
        dashboard=one(c,"SELECT id FROM resources WHERE name='Demo Dashboard'")[0]
        check('blocked device is denied everywhere',decision(c,admin,did,dashboard,True,0)[0]=='DENY')
        save_analysis(c,'url',{'user_ref':admin['email']},url,'test')
        check('server-observed risk is applied',observed_risk(c,admin,None)>=30)
        chain='GENESIS';intact=True
        for r in rows(c,'SELECT * FROM audit ORDER BY id'):
            intact&=r['prev_hash']==chain and hashlib.sha256(f"{chain}|{r['at']}|{r['actor']}|{r['action']}|{r['details']}".encode()).hexdigest()==r['chain_hash'];chain=r['chain_hash']
        check('audit hash chain is intact',intact)
    init_db(admin_password=secrets.token_urlsafe(18))
    with conn() as c:check('restart does not reset the admin password',password_ok(password,one(c,'SELECT password_hash FROM users WHERE id=1')[0]))
    print(f'CloudShield self-tests passed: {sum(results)}/{len(results)}')
    if not all(results):raise SystemExit(1)
def selftest():
    global DB
    original=DB
    try:
        with tempfile.TemporaryDirectory(prefix='cloudshield-test-') as folder:
            DB=Path(folder)/'test.sqlite3';password=secrets.token_urlsafe(18)
            init_db(DEFAULT_ADMIN_EMAIL,password,'')
            _selftest_inner(password)
    finally:DB=original

def account_command(email,kind):
    init_db(check_legacy=False)
    email=email.strip().lower()
    with LOCK,conn() as c:
        u=one(c,'SELECT id FROM users WHERE email=?',(email,))
        if not u:raise SystemExit('No user with that email address')
        if kind=='password':
            password=read_new_password(f'New password for {email}: ')
            if password_problem(password) or password=='admin123':raise SystemExit(password_problem(password) or 'Choose another password')
            c.execute('UPDATE users SET password_hash=? WHERE id=?',(password_hash(password),u['id']));c.execute('DELETE FROM sessions WHERE user_id=?',(u['id'],))
            audit(c,'local-cli','password_changed',email)
        else:
            secret=new_totp_secret()
            c.execute('UPDATE users SET otp_secret=?,otp_counter=0 WHERE id=?',(secret,u['id']));audit(c,'local-cli','mfa_enrolled',email)
    if kind=='password':print('Password updated. Existing sessions were signed out.')
    else:
        label=urllib.parse.quote('CloudShield AI:'+email)
        print('Add this account to an authenticator app (manual entry, time-based). It is shown only now; do not share it.')
        print('  Secret:',secret)
        print(f'  URI:    otpauth://totp/{label}?secret={secret}&issuer=CloudShield%20AI')

def main(argv=None):
    parser=argparse.ArgumentParser(description='CloudShield AI local prototype')
    group=parser.add_mutually_exclusive_group()
    group.add_argument('--test',action='store_true',help='run self-tests on a temporary database')
    group.add_argument('--set-password',metavar='EMAIL',help='set or reset a user password')
    group.add_argument('--setup-mfa',metavar='EMAIL',help='create a new authenticator secret for a user')
    parser.add_argument('--no-browser',action='store_true',help='do not open a web browser')
    args=parser.parse_args(argv)
    if args.test:return selftest()
    if args.set_password:return account_command(args.set_password,'password')
    if args.setup_mfa:return account_command(args.setup_mfa,'mfa')
    try:port=int(env('CLOUDSHIELD_PORT','0'))
    except ValueError:port=-1
    if not 0<=port<=65535:raise SystemExit('CLOUDSHIELD_PORT must be a number from 0 to 65535')
    init_db()
    if not port:
        import socket
        with socket.socket() as s:s.bind((HOST,0));port=s.getsockname()[1]
    url=f'http://{HOST}:{port}/';print('CloudShield AI:',url,'\nDatabase:',DB,flush=True)
    with conn() as c:
        for u in rows(c,"SELECT email FROM users WHERE role='admin' AND active=1 AND otp_secret=''"):
            print(f"MFA not enrolled. Run: python CloudShield.py --setup-mfa {u['email']}",flush=True)
    if not args.no_browser:threading.Timer(0.7,lambda:webbrowser.open(url)).start()
    uvicorn.run(app,host=HOST,port=port,log_level='warning',access_log=False)
if __name__=='__main__':main()
