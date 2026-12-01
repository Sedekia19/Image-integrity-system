import base64
import hashlib
import io
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get('IMAGEGUARD_DATA', str(ROOT / 'data'))).resolve()
DATA.mkdir(parents=True, exist_ok=True)
for folder in ('originals', 'copies', 'keys'): (DATA / folder).mkdir(exist_ok=True)
DB = DATA / 'imageguard.sqlite3'
MAX_BYTES = 12 * 1024 * 1024
WORKER_SLOTS = threading.BoundedSemaphore(2)
LIMIT_LOCK = threading.Lock()
LOGIN_ATTEMPTS = {}
try:
    import PIL
    IMAGE_PYTHON = sys.executable
except ImportError:
    bundled = Path.home()/'.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
    IMAGE_PYTHON = os.environ.get('IMAGEGUARD_IMAGE_PYTHON', str(bundled) if bundled.exists() else sys.executable)

@contextmanager
def conn():
    db=sqlite3.connect(DB, timeout=20); db.row_factory=sqlite3.Row
    try:
        with db: yield db
    finally: db.close()

with conn() as db:
    db.executescript('''
    CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id TEXT, expires REAL);
    CREATE TABLE IF NOT EXISTS images(id TEXT PRIMARY KEY, manifest TEXT, signature TEXT, path TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS attacks(id TEXT PRIMARY KEY, image_id TEXT, kind TEXT, params TEXT, path TEXT, created TEXT, user TEXT);
    CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, image_id TEXT, result TEXT, created TEXT);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, user TEXT, action TEXT, reference TEXT, detail TEXT);
    ''')

key_path=DATA/'keys'/'signing.pem'
if not key_path.exists():
    key=Ed25519PrivateKey.generate()
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    if os.name!='nt': key_path.chmod(0o600)
KEY=serialization.load_pem_private_key(key_path.read_bytes(), password=None)
app=FastAPI(title='ImageGuard Integrity API',version='1.0.0')

def now(): return datetime.now(timezone.utc).isoformat()
def uid(prefix): return f'{prefix}-{uuid.uuid4().hex[:10].upper()}'
def digest(data): return hashlib.sha256(data).hexdigest()
def canonical(manifest): return json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()
def password_hash(password, salt=None):
    salt=salt or secrets.token_hex(16)
    return salt+':'+hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex()
def audit(user,action,reference='',detail=''):
    with conn() as db: db.execute('INSERT INTO audit(created,user,action,reference,detail) VALUES(?,?,?,?,?)',(now(),user,action,reference,detail))

@app.middleware('http')
async def security(request, call_next):
    if request.method in ('POST','PUT','DELETE'):
        origin=request.headers.get('origin')
        if origin and origin not in (str(request.base_url).rstrip('/'), 'http://127.0.0.1:5173', 'http://localhost:5173'):
            return JSONResponse({'detail':'Cross-origin mutation denied.'},status_code=403)
    response=await call_next(request)
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Referrer-Policy']='same-origin'
    response.headers['Content-Security-Policy']="default-src 'self'; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
    if request.url.path.startswith('/api'): response.headers['Cache-Control']='no-store'
    return response

async def body(request):
    content=bytearray()
    async for part in request.stream():
        content.extend(part)
        if len(content)>MAX_BYTES*3: raise HTTPException(413,'Request is too large.')
    try: result=json.loads(content)
    except (ValueError,UnicodeError): raise HTTPException(400,'Invalid JSON body.')
    if not isinstance(result,dict): raise HTTPException(400,'Expected a JSON object.')
    return result

def bytes_from(value):
    try: data=base64.b64decode(value,validate=True)
    except Exception: raise HTTPException(400,'Invalid file encoding.')
    if not data: raise HTTPException(400,'The image is empty.')
    if len(data)>MAX_BYTES: raise HTTPException(413,'Images must be 12 MB or smaller.')
    return data

def worker(op, **kwargs):
    if not WORKER_SLOTS.acquire(timeout=3): raise HTTPException(429,'Image lab is busy. Retry shortly.')
    try:
        p=subprocess.run([IMAGE_PYTHON,str(ROOT/'backend'/'image_worker.py')],input=json.dumps({'op':op,**kwargs}),text=True,capture_output=True,timeout=35)
        if p.returncode: raise HTTPException(503,'Image processing unavailable. Install requirements.txt or configure IMAGEGUARD_IMAGE_PYTHON.')
        result=json.loads(p.stdout)
        if not result['ok']: raise HTTPException(422,result['error'])
        return result['result']
    except subprocess.TimeoutExpired: raise HTTPException(422,'Image processing timed out.')
    finally: WORKER_SLOTS.release()

def user(request:Request):
    token=request.cookies.get('imageguard_session','')
    with conn() as db: row=db.execute('SELECT u.id,u.username,u.role FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.token=? AND s.expires>?',(digest(token.encode()),time.time())).fetchone()
    if not row: raise HTTPException(401,'Please sign in.')
    return dict(row)
def roles(u, *allowed):
    if u['role'] not in allowed: raise HTTPException(403,'Your role does not permit this operation.')

def issue_session(u):
    token=secrets.token_urlsafe(40)
    with conn() as db:
        db.execute('DELETE FROM sessions WHERE expires<?',(time.time(),))
        db.execute('INSERT INTO sessions VALUES(?,?,?)',(digest(token.encode()),u['id'],time.time()+8*3600))
    response=JSONResponse({'user':{k:u[k] for k in ('id','username','role')}})
    response.set_cookie('imageguard_session',token,httponly=True,samesite='strict',secure=os.environ.get('IMAGEGUARD_HTTPS')=='1',max_age=28800)
    return response

@app.get('/api/session')
def session(request:Request):
    with conn() as db: setup=db.execute('SELECT COUNT(*) FROM users').fetchone()[0]==0
    try: current=user(request)
    except HTTPException: current=None
    return {'needs_setup':setup,'user':current}

@app.post('/api/setup')
async def setup(request:Request):
    p=await body(request); username=str(p.get('username','')).strip(); password=str(p.get('password',''))
    if not 2<=len(username)<=60 or not 10<=len(password)<=200: raise HTTPException(400,'Use a name of 2–60 characters and a password of 10–200 characters.')
    u={'id':uid('USR'),'username':username,'role':'administrator'}
    with conn() as db:
        db.execute('BEGIN IMMEDIATE')
        if db.execute('SELECT COUNT(*) FROM users').fetchone()[0]: raise HTTPException(409,'Setup is already complete.')
        db.execute('INSERT INTO users VALUES(?,?,?,?)',(u['id'],username,password_hash(password),u['role']))
    audit(username,'Lab initialized',detail='Administrator created')
    return issue_session(u)

@app.post('/api/login')
async def login(request:Request):
    p=await body(request); address=request.client.host if request.client else 'local'
    with LIMIT_LOCK:
        attempts=[t for t in LOGIN_ATTEMPTS.get(address,[]) if t>time.time()-60]
        if len(attempts)>=10: raise HTTPException(429,'Too many attempts. Wait one minute.')
        LOGIN_ATTEMPTS[address]=attempts+[time.time()]
    with conn() as db: row=db.execute('SELECT * FROM users WHERE username=?',(str(p.get('username','')),)).fetchone()
    password=str(p.get('password',''))
    if len(password)>200: raise HTTPException(401,'Invalid username or password.')
    expected=password_hash(password,row['password'].split(':')[0] if row else '00'*16)
    if not row or not secrets.compare_digest(expected,row['password']): raise HTTPException(401,'Invalid username or password.')
    audit(row['username'],'Signed in')
    return issue_session(dict(row))

@app.post('/api/logout')
def logout(request:Request,u=Depends(user)):
    with conn() as db: db.execute('DELETE FROM sessions WHERE token=?',(digest(request.cookies.get('imageguard_session','').encode()),))
    r=JSONResponse({'ok':True}); r.delete_cookie('imageguard_session'); return r

@app.get('/api/users')
def users(u=Depends(user)):
    roles(u,'administrator')
    with conn() as db: return [dict(r) for r in db.execute('SELECT id,username,role FROM users ORDER BY username')]

@app.post('/api/users')
async def add_user(request:Request,u=Depends(user)):
    roles(u,'administrator'); p=await body(request)
    name=str(p.get('username','')).strip(); password=str(p.get('password','')); role=p.get('role')
    if not 2<=len(name)<=60 or not 10<=len(password)<=200 or role not in ('defender','attacker','administrator'): raise HTTPException(400,'Check the name, password length and role.')
    try:
        with conn() as db: db.execute('INSERT INTO users VALUES(?,?,?,?)',(uid('USR'),name,password_hash(password),role))
    except sqlite3.IntegrityError: raise HTTPException(409,'Username already exists.')
    audit(u['username'],'User created',name,role); return {'ok':True}

def register(data,filename,u):
    info=worker('inspect',data=base64.b64encode(data).decode()); image_id=uid('IMG')
    filename=Path(str(filename).replace('\\','/')).name[:150] or 'image'
    manifest={'id':image_id,'filename':filename,'sha256':digest(data),'bytes':len(data),'created':now(),**info}
    signed=base64.b64encode(KEY.sign(canonical(manifest))).decode()
    path=f'originals/{image_id}.image'; (DATA/path).write_bytes(data)
    with conn() as db: db.execute('INSERT INTO images VALUES(?,?,?,?,?)',(image_id,json.dumps(manifest),signed,path,'Registered'))
    audit(u['username'],'Image registered',image_id,filename)
    return {**manifest,'signature':signed,'status':'Registered'}

def image_row(image_id):
    with conn() as db: row=db.execute('SELECT * FROM images WHERE id=?',(image_id,)).fetchone()
    if not row: raise HTTPException(404,'Reference image not found.')
    return dict(row)

def signature_ok(row, manifest=None):
    try:
        value=manifest if manifest is not None else json.loads(row['manifest'])
        if value['id'] != row['id']: return False
        KEY.public_key().verify(base64.b64decode(row['signature'],validate=True),canonical(value)); return True
    except (InvalidSignature,ValueError,KeyError,TypeError): return False

@app.get('/api/images')
def images(u=Depends(user)):
    with conn() as db: rows=db.execute('SELECT * FROM images ORDER BY rowid DESC').fetchall()
    return [{**json.loads(r['manifest']),'signature':r['signature'],'status':r['status'],'signature_valid':signature_ok(r)} for r in rows]

@app.post('/api/images')
async def upload(request:Request,u=Depends(user)):
    roles(u,'administrator','defender'); p=await body(request)
    return await run_in_threadpool(register,bytes_from(p.get('data')),p.get('filename','image'),u)

@app.get('/api/images/{image_id}/file')
def original(image_id:str,u=Depends(user)):
    r=image_row(image_id)
    if not signature_ok(r): raise HTTPException(409,'Reference signature is invalid.')
    data=(DATA/r['path']).read_bytes(); meta=json.loads(r['manifest'])
    if digest(data)!=meta['sha256']: raise HTTPException(409,'Stored original has changed.')
    return Response(data,media_type={'PNG':'image/png','JPEG':'image/jpeg','WEBP':'image/webp'}[meta['format']])

@app.get('/api/attacks')
def attacks(u=Depends(user)):
    with conn() as db: return [{k:r[k] for k in ('id','image_id','kind','params','created','user')} for r in db.execute('SELECT * FROM attacks ORDER BY rowid DESC')]

def attack(image_id,kind,params,replacement,u):
    row=image_row(image_id)
    if not signature_ok(row): raise HTTPException(409,'Trusted reference signature failed.')
    original=(DATA/row['path']).read_bytes()
    if digest(original)!=json.loads(row['manifest'])['sha256']: raise HTTPException(409,'Stored original hash failed.')
    if kind not in ('pixel','metadata','replacement','compression','corruption','conversion','reference'): raise HTTPException(400,'Unknown attack type.')
    attack_id=uid('ATK'); ext={'PNG':'png','JPEG':'jpg','WEBP':'webp'}[json.loads(row['manifest'])['format']]
    if kind=='reference':
        altered=original
    else:
        result=worker('attack',data=base64.b64encode(original).decode(),kind=kind,params=params,replacement=base64.b64encode(replacement).decode() if replacement else None)
        altered=base64.b64decode(result['data']); ext=result['extension']
    path=f'copies/{attack_id}.{ext}'; (DATA/path).write_bytes(altered)
    created=now()
    with conn() as db: db.execute('INSERT INTO attacks VALUES(?,?,?,?,?,?,?)',(attack_id,image_id,kind,json.dumps(params),path,created,u['username']))
    audit(u['username'],'Attack simulated',image_id,kind)
    return {'id':attack_id,'image_id':image_id,'kind':kind,'created':created,'sha256':digest(altered),'bytes':len(altered),'file_url':f'/api/attacks/{attack_id}/file'}

@app.post('/api/attacks')
async def simulate(request:Request,u=Depends(user)):
    roles(u,'administrator','attacker'); p=await body(request)
    params=p.get('params',{})
    if not isinstance(params,dict): raise HTTPException(400,'Invalid parameters.')
    try: return await run_in_threadpool(attack,str(p.get('image_id','')),str(p.get('kind','')),params,bytes_from(p.get('replacement')) if p.get('replacement') else None,u)
    except (ValueError,TypeError): raise HTTPException(400,'Check the attack parameters.')

def attack_row(attack_id):
    with conn() as db: row=db.execute('SELECT * FROM attacks WHERE id=?',(attack_id,)).fetchone()
    if not row: raise HTTPException(404,'Working copy not found.')
    return dict(row)

@app.get('/api/attacks/{attack_id}/file')
def copy_file(attack_id:str,download:bool=False,u=Depends(user)):
    r=attack_row(attack_id); path=DATA/r['path']
    return FileResponse(path,filename=path.name if download else None,media_type={'.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.webp':'image/webp'}.get(path.suffix,'application/octet-stream'))

def verify(data,image_id,u,test_reference=False,attack_id=None):
    report={'id':uid('VER'),'image_id':image_id,'created':now(),'submitted_sha256':digest(data),'submitted_bytes':len(data),'attack_id':attack_id,'reference_simulation':test_reference}
    try: submitted=worker('inspect',data=base64.b64encode(data).decode()); report['submitted']=submitted
    except HTTPException as exc:
        if exc.status_code!=422: raise
        submitted=None; report['validation_error']=str(exc.detail)
    try: row=image_row(image_id)
    except HTTPException: row=None
    if row:
        manifest=json.loads(row['manifest']); reference=dict(manifest)
        if test_reference: reference['sha256']='0'*64
        valid=signature_ok(row,reference)
        original=(DATA/row['path']).read_bytes()
        storage_valid=digest(original)==manifest['sha256']
        report.update({'original_sha256':reference['sha256'],'signature_valid':valid,'original_storage_valid':storage_valid,'hash_matches':digest(data)==reference['sha256'],'original':manifest})
        if submitted is None: result='Invalid image'
        elif not valid or not storage_valid: result='Untrusted reference'
        else:
            result='Authentic' if report['hash_matches'] else 'Tampered'
            comparison=worker('compare',data=base64.b64encode(original).decode(),other=base64.b64encode(data).decode())
            report['comparison']=comparison
            old=manifest['metadata']; new=submitted['metadata']
            report['metadata_differences']=[{'field':k,'original':old.get(k),'submitted':new.get(k)} for k in sorted(set(old)|set(new)) if old.get(k)!=new.get(k)]
            if result=='Authentic': report['finding']='Exact file match. Signed reference and stored original verified.'
            elif comparison['dimensions_changed']: report['finding']='Image dimensions and decoded content differ.'
            elif not comparison['pixels_equal']: report['finding']='Decoded pixel content differs. Metadata and encoding differences are shown separately.'
            elif report['metadata_differences']: report['finding']='Pixels are unchanged; metadata differs.'
            else: report['finding']='Pixels and extracted metadata match; the file encoding or unexamined file content differs.'
    else: result='Invalid image' if submitted is None else 'Unknown image'
    report['result']=result
    report.setdefault('finding',{'Invalid image':'File bytes were hashed, but the image could not be decoded.','Unknown image':'No trusted reference exists for the submitted reference ID.','Untrusted reference':'The reference signature or original storage check failed. Authenticity cannot be established.'}.get(result,''))
    with conn() as db:
        db.execute('INSERT INTO reports VALUES(?,?,?,?)',(report['id'],image_id,json.dumps(report),report['created']))
        # Disposable reference tests must not change trusted image status.
        if row and not test_reference: db.execute('UPDATE images SET status=? WHERE id=?',(result,image_id))
    audit(u['username'],'Image verified',image_id,result)
    return report

@app.post('/api/verify')
async def verification(request:Request,u=Depends(user)):
    roles(u,'administrator','defender'); p=await body(request); attack_id=p.get('attack_id'); ref=str(p.get('image_id',''))
    if attack_id:
        r=attack_row(str(attack_id))
        if r['image_id']!=ref: raise HTTPException(400,'Working copy belongs to a different reference.')
        return await run_in_threadpool(verify,(DATA/r['path']).read_bytes(),ref,u,r['kind']=='reference',r['id'])
    if p.get('use_original'):
        row=image_row(ref); data=(DATA/row['path']).read_bytes()
    else: data=bytes_from(p.get('data'))
    return await run_in_threadpool(verify,data,ref,u)

@app.get('/api/reports')
def reports(u=Depends(user)):
    roles(u,'administrator','defender')
    with conn() as db: return [json.loads(r['result']) for r in db.execute('SELECT result FROM reports ORDER BY rowid DESC')]

@app.get('/api/reports/{report_id}/download')
def report_download(report_id:str,u=Depends(user)):
    roles(u,'administrator','defender')
    with conn() as db: r=db.execute('SELECT result FROM reports WHERE id=?',(report_id,)).fetchone()
    if not r: raise HTTPException(404,'Report not found.')
    return Response(json.dumps(json.loads(r['result']),indent=2),media_type='application/json',headers={'Content-Disposition':f'attachment; filename="{report_id}.json"'})

@app.get('/api/audit')
def logs(u=Depends(user)):
    roles(u,'administrator','defender')
    with conn() as db: return [dict(r) for r in db.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 500')]

@app.get('/api/overview')
def overview(u=Depends(user)):
    with conn() as db:
        total=db.execute('SELECT COUNT(*) FROM images').fetchone()[0]; attack_count=db.execute('SELECT COUNT(*) FROM attacks').fetchone()[0]
        statuses={r['status']:r['n'] for r in db.execute('SELECT status,COUNT(*) n FROM images GROUP BY status')}
        recent=[dict(r) for r in db.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 6')]
        timeline=[dict(r) for r in db.execute("SELECT substr(created,1,10) date,COUNT(*) count FROM reports GROUP BY date ORDER BY date DESC LIMIT 7")]
        verification_count=db.execute('SELECT COUNT(*) FROM reports').fetchone()[0]
    return {'registered':total,'attacks':attack_count,'authentic':statuses.get('Authentic',0),'tampered':statuses.get('Tampered',0),'statuses':statuses,'recent':recent,'timeline':timeline,'verifications':verification_count,'public_key':base64.b64encode(KEY.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()}

@app.post('/api/seed')
def seed(u=Depends(user)):
    roles(u,'administrator')
    with conn() as db:
        db.execute('BEGIN IMMEDIATE')
        if db.execute('SELECT COUNT(*) FROM images').fetchone()[0]: raise HTTPException(409,'Sample data can only be loaded into an empty repository.')
        # Reserve initialization while the image worker runs.
        if db.execute("SELECT COUNT(*) FROM audit WHERE action='Sample load started'").fetchone()[0]: raise HTTPException(409,'Sample initialization already started.')
        db.execute('INSERT INTO audit(created,user,action,reference,detail) VALUES(?,?,?,?,?)',(now(),u['username'],'Sample load started','','Generated illustration samples'))
    records=[register(base64.b64decode(b),name,u) for b,name in zip(worker('seed'),['alpine-observatory.png','forest-reserve.png','northern-ridge.png','desert-horizon.png'])]
    for r in records[:2]: verify((DATA/image_row(r['id'])['path']).read_bytes(),r['id'],u)
    for r,kind in zip(records[2:],['pixel','metadata']):
        a=attack(r['id'],kind,{'Author':'Modified in attack lab','Description':'Demonstration metadata change'},None,u)
        ar=attack_row(a['id']); verify((DATA/ar['path']).read_bytes(),r['id'],u,attack_id=a['id'])
    return {'ok':True,'count':4}

DIST=ROOT/'dist'
if DIST.exists():
    app.mount('/assets',StaticFiles(directory=DIST/'assets'),name='assets')
    @app.get('/{path:path}')
    def frontend(path:str):
        if path.startswith('api/'): raise HTTPException(404,'API route not found.')
        return FileResponse(DIST/'index.html')
