# Mapa seguro de colaboradores

## Seguridad implementada
- Contraseñas con hash `scrypt` de Werkzeug. No se pueden descifrar.
- Datos de colaboradores cifrados en SQLite con Fernet (AES128-CBC + HMAC-SHA256).
- Sesiones HttpOnly, SameSite=Lax, CSRF y roles administrador/consulta.
- HTTPS debe mantenerse activo en PythonAnywhere.

## Variables obligatorias
Genere las claves una sola vez:
```bash
python -c "import secrets; print(secrets.token_hex(32))"
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```
Configure antes de importar la app:
```bash
export SECRET_KEY='resultado-1'
export FERNET_KEY='resultado-2'
export ADMIN_USER='admin'
export ADMIN_PASSWORD='UnaClaveLargaYUnica'
export COOKIE_SECURE='1'
```
En PythonAnywhere, añada estas asignaciones al inicio del archivo WSGI usando `os.environ`, antes de `from app import app as application`.

## WSGI de PythonAnywhere
```python
import os, sys
os.environ['SECRET_KEY']='...'
os.environ['FERNET_KEY']='...'
os.environ['ADMIN_USER']='admin'
os.environ['ADMIN_PASSWORD']='...'
os.environ['COOKIE_SECURE']='1'
path='/home/TU_USUARIO/mapa_seguro'
if path not in sys.path: sys.path.insert(0,path)
from app import app as application
```

## Instalación
```bash
mkvirtualenv --python=/usr/bin/python3.13 mapaenv
cd ~/mapa_seguro
pip install -r requirements.txt
```
Suba el GeoJSON como `data/cundinamarca_municipios.geojson`. Cree una Web App con Manual Configuration, relacione el virtualenv y recargue.

## Advertencias
- Guarde FERNET_KEY fuera del repositorio y tenga una copia segura. Si se pierde, los datos no se recuperan.
- No cambie FERNET_KEY con datos existentes sin ejecutar una migración de recifrado.
- SQLite cifra campos sensibles, no el archivo completo. Para cifrado integral use SQLCipher o PostgreSQL con cifrado de disco.
