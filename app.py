import os, json, sqlite3
from functools import wraps
from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, InvalidToken

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'data', 'colaboradores.db')
GEOJSON_PATH = os.path.join(BASE_DIR, 'data', 'cundinamarca_municipios.geojson')

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get('SECRET_KEY', 'CAMBIAR-ANTES-DE-PUBLICAR'),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', '1') == '1',
    MAX_CONTENT_LENGTH=20 * 1024 * 1024,
)

FERNET_KEY = os.environ.get('FERNET_KEY')
if not FERNET_KEY:
    raise RuntimeError('Defina FERNET_KEY antes de iniciar la aplicacion.')
fernet = Fernet(FERNET_KEY.encode())

SENSITIVE_FIELDS = ('nombre','cargo','tarea','telefono','correo','observaciones')

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    return con

def enc(value):
    return fernet.encrypt((value or '').encode()).decode()

def dec(value):
    if not value: return ''
    try: return fernet.decrypt(value.encode()).decode()
    except InvalidToken: return '[No se pudo descifrar: clave incorrecta]'

def serialize(row):
    d = dict(row)
    for field in SENSITIVE_FIELDS:
        if field in d: d[field] = dec(d[field])
    return d

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with db() as con:
        con.executescript('''
        CREATE TABLE IF NOT EXISTS usuarios(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          usuario TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          nombre TEXT NOT NULL,
          rol TEXT NOT NULL DEFAULT 'administrador' CHECK(rol IN ('administrador','consulta')),
          activo INTEGER NOT NULL DEFAULT 1,
          creado_en TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS municipios(codigo TEXT PRIMARY KEY,nombre TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS colaboradores(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          codigo_municipio TEXT NOT NULL,
          nombre TEXT NOT NULL,cargo TEXT,tarea TEXT NOT NULL,telefono TEXT,correo TEXT,observaciones TEXT,
          creado_en TEXT DEFAULT CURRENT_TIMESTAMP,actualizado_en TEXT DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY(codigo_municipio) REFERENCES municipios(codigo)
        );
        CREATE INDEX IF NOT EXISTS idx_colaborador_municipio ON colaboradores(codigo_municipio);
        ''')
        count=con.execute('SELECT COUNT(*) FROM usuarios').fetchone()[0]
        if count == 0:
            user=os.environ.get('ADMIN_USER','admin')
            password=os.environ.get('ADMIN_PASSWORD')
            if not password: raise RuntimeError('Primera ejecucion: defina ADMIN_PASSWORD.')
            con.execute('INSERT INTO usuarios(usuario,password_hash,nombre,rol) VALUES(?,?,?,?)',
                        (user,generate_password_hash(password, method='scrypt'),'Administrador','administrador'))

def login_required(fn):
    @wraps(fn)
    def wrapped(*a,**kw):
        if not session.get('user_id'):
            if request.path.startswith('/api/'): return jsonify({'error':'Sesion no valida'}),401
            return redirect(url_for('login'))
        return fn(*a,**kw)
    return wrapped

def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapped(*a,**kw):
        if session.get('rol')!='administrador': return jsonify({'error':'No autorizado'}),403
        return fn(*a,**kw)
    return wrapped

def csrf_required(fn):
    @wraps(fn)
    def wrapped(*a,**kw):
        token=request.headers.get('X-CSRF-Token') or request.form.get('csrf_token')
        if not token or token != session.get('csrf_token'): return jsonify({'error':'Token CSRF invalido'}),400
        return fn(*a,**kw)
    return wrapped

def csrf_token():
    if not session.get('csrf_token'): session['csrf_token']=os.urandom(24).hex()
    return session['csrf_token']
app.jinja_env.globals['csrf_token']=csrf_token

@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        with db() as con: u=con.execute('SELECT * FROM usuarios WHERE usuario=? AND activo=1',(request.form.get('usuario','').strip(),)).fetchone()
        if u and check_password_hash(u['password_hash'],request.form.get('password','')):
            session.clear(); session.update(user_id=u['id'],usuario=u['usuario'],nombre=u['nombre'],rol=u['rol']); csrf_token()
            return redirect(url_for('index'))
        flash('Usuario o contrasena incorrectos.','error')
    return render_template('login.html')

@app.post('/logout')
@login_required
@csrf_required
def logout(): session.clear(); return redirect(url_for('login'))

@app.get('/')
@login_required
def index(): return render_template('index.html')

@app.get('/api/geojson')
@login_required
def geojson():
    if not os.path.exists(GEOJSON_PATH): return jsonify({'error':'Suba data/cundinamarca_municipios.geojson'}),404
    with open(GEOJSON_PATH,encoding='utf-8') as f: return jsonify(json.load(f))

def import_municipios(data):
    rows=[]
    for feature in data.get('features',[]):
        p=feature.get('properties') or {}
        codigo=next((p.get(k) for k in ['MpCodigo','MPCODIGO','mpcodigo','codigo','CODIGO','MPIO_CCNCT','MPIO_CDPMP'] if p.get(k) not in (None,'')),None)
        nombre=next((p.get(k) for k in ['MpNombre','MPNOMBRE','mpnombre','nombre','NOMBRE','MPIO_CNMBR','NOM_MPIO'] if p.get(k) not in (None,'')),None)
        if codigo and nombre: rows.append((str(codigo).strip(),str(nombre).strip()))
    with db() as con: con.executemany('INSERT INTO municipios(codigo,nombre) VALUES(?,?) ON CONFLICT(codigo) DO UPDATE SET nombre=excluded.nombre',rows)
    return len(rows)

@app.post('/api/importar-geojson')
@admin_required
@csrf_required
def importar_geojson():
    archivo=request.files.get('archivo')
    try:
        data=json.load(archivo.stream)
        if data.get('type')!='FeatureCollection': raise ValueError('Se esperaba FeatureCollection')
        with open(GEOJSON_PATH,'w',encoding='utf-8') as f: json.dump(data,f,ensure_ascii=False)
        return jsonify({'municipios_importados':import_municipios(data)})
    except Exception as e: return jsonify({'error':f'GeoJSON invalido: {e}'}),400

@app.get('/api/municipios/<codigo>/colaboradores')
@login_required
def listar(codigo):
    with db() as con:
        mun=con.execute('SELECT * FROM municipios WHERE codigo=?',(codigo,)).fetchone()
        rows=con.execute('SELECT * FROM colaboradores WHERE codigo_municipio=? ORDER BY id',(codigo,)).fetchall()
    return jsonify({'municipio':dict(mun) if mun else None,'colaboradores':[serialize(r) for r in rows]})

def payload_valid(p):
    if not all(str(p.get(x,'')).strip() for x in ('codigo_municipio','nombre','tarea')): return 'Municipio, nombre y tarea son obligatorios.'
    return None

@app.post('/api/colaboradores')
@admin_required
@csrf_required
def crear():
    p=request.get_json() or {}; error=payload_valid(p)
    if error:return jsonify({'error':error}),400
    vals=[enc(str(p.get(f,'')).strip()) for f in SENSITIVE_FIELDS]
    with db() as con:
        cur=con.execute('INSERT INTO colaboradores(codigo_municipio,nombre,cargo,tarea,telefono,correo,observaciones) VALUES(?,?,?,?,?,?,?)',[str(p['codigo_municipio'])]+vals)
        row=con.execute('SELECT * FROM colaboradores WHERE id=?',(cur.lastrowid,)).fetchone()
    return jsonify(serialize(row)),201

@app.put('/api/colaboradores/<int:cid>')
@admin_required
@csrf_required
def editar(cid):
    p=request.get_json() or {}; error=payload_valid(p)
    if error:return jsonify({'error':error}),400
    vals=[enc(str(p.get(f,'')).strip()) for f in SENSITIVE_FIELDS]
    with db() as con:
        cur=con.execute('UPDATE colaboradores SET codigo_municipio=?,nombre=?,cargo=?,tarea=?,telefono=?,correo=?,observaciones=?,actualizado_en=CURRENT_TIMESTAMP WHERE id=?',[str(p['codigo_municipio'])]+vals+[cid])
        if not cur.rowcount:return jsonify({'error':'No encontrado'}),404
        row=con.execute('SELECT * FROM colaboradores WHERE id=?',(cid,)).fetchone()
    return jsonify(serialize(row))

@app.delete('/api/colaboradores/<int:cid>')
@admin_required
@csrf_required
def eliminar(cid):
    with db() as con: cur=con.execute('DELETE FROM colaboradores WHERE id=?',(cid,))
    return ('',204) if cur.rowcount else (jsonify({'error':'No encontrado'}),404)

init_db()
if os.path.exists(GEOJSON_PATH):
    try:
        with open(GEOJSON_PATH,encoding='utf-8') as f: import_municipios(json.load(f))
    except Exception: pass

if __name__=='__main__': app.run(host='127.0.0.1',port=5000,debug=False)
