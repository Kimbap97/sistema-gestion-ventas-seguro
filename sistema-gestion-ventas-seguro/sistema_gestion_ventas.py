import sqlite3
import hashlib
import os
import hmac
import pyotp
from datetime import datetime
from getpass import getpass

# =========================
# EXCEPCIONES PERSONALIZADAS
# =========================

class AutenticacionError(Exception):
    pass

class PermisoError(Exception):
    pass

class StockError(Exception):
    pass

# =========================
# UTILIDADES DE SEGURIDAD
# =========================

def hash_password(password: str, salt: bytes = None) -> tuple:
    if not salt:
        salt = os.urandom(16)
    hashed = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode(),
        salt,
        100_000
    )
    return salt, hashed

def verificar_password(password: str, salt: bytes, hashed: bytes) -> bool:
    new_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode(),
        salt,
        100_000
    )
    return hmac.compare_digest(new_hash, hashed)

# =========================
# MODELOS
# =========================

class Colaborador:
    def __init__(self, id_colaborador, nombre, username, rol, activo=True):
        self.id_colaborador = id_colaborador
        self.nombre = nombre
        self.username = username
        self.rol = rol
        self.activo = activo
        self.secret_2fa = None

class Venta:
    def __init__(self, id_venta, fecha, total, id_colaborador, cliente, detalle, numero_boleta, pagos):
        self.id_venta = id_venta
        self.fecha = fecha
        self.total = total
        self.id_colaborador = id_colaborador
        self.cliente = cliente
        self.detalle = detalle
        self.numero_boleta = numero_boleta
        self.pagos = pagos

# =========================
# BASE DE DATOS
# =========================

def conectar_db():
    return sqlite3.connect("sistema.db")

def inicializar_db():
    conn = conectar_db()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS colaboradores (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT,
        username TEXT UNIQUE,
        rol TEXT,
        activo INTEGER,
        salt BLOB,
        password BLOB,
        secret_2fa TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS ventas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fecha TEXT,
        total INTEGER,
        id_colaborador INTEGER,
        cliente TEXT,
        detalle TEXT,
        numero_boleta TEXT,
        pagos TEXT
    )
    """)

    conn.commit()
    conn.close()

# =========================
# AUTENTICADOR
# =========================

class Autenticador:
    def __init__(self):
        self.intentos_fallidos = 0

    def login(self):
        username = input("Usuario: ")
        password = getpass("Contraseña: ")

        conn = conectar_db()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM colaboradores WHERE username = ?", (username,))
        fila = cursor.fetchone()
        conn.close()

        if not fila:
            raise AutenticacionError("Usuario no encontrado.")

        _, nombre, username, rol, activo, salt, hashed, secret_2fa = fila

        if not activo:
            raise AutenticacionError("Usuario inactivo.")

        if not verificar_password(password, salt, hashed):
            self.intentos_fallidos += 1
            raise AutenticacionError("Contraseña incorrecta.")

        totp = pyotp.TOTP(secret_2fa)
        codigo = input("Código 2FA: ")

        if not totp.verify(codigo):
            raise AutenticacionError("Código 2FA inválido.")

        colaborador = Colaborador(fila[0], nombre, username, rol)
        colaborador.secret_2fa = secret_2fa
        return colaborador

# =========================
# VENTAS
# =========================

def registrar_venta(colaborador: Colaborador):
    if colaborador.rol not in ["admin", "vendedor"]:
        raise PermisoError("No tiene permiso para vender.")

    cliente = input("Cliente: ")
    total = int(input("Total venta: "))
    detalle = input("Detalle: ")
    pagos = input("Método de pago: ")
    numero_boleta = f"BOL-{datetime.now().strftime('%Y%m%d%H%M%S')}"

    conn = conectar_db()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO ventas (fecha, total, id_colaborador, cliente, detalle, numero_boleta, pagos)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().isoformat(),
        total,
        colaborador.id_colaborador,
        cliente,
        detalle,
        numero_boleta,
        pagos
    ))
    conn.commit()
    conn.close()

    print("Venta registrada correctamente.")

# =========================
# MAIN
# =========================

def main():
    inicializar_db()
    auth = Autenticador()

    try:
        usuario = auth.login()
        print(f"\nBienvenido {usuario.nombre} ({usuario.rol})")
        registrar_venta(usuario)
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    main()
