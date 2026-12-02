import hashlib
import hmac
import html
import json
import os
import queue
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

try:
    from zoneinfo import ZoneInfo
except ImportError:
    ZoneInfo = None

# ==========================================================
# CONFIGURACIÓN (se lee de variables de entorno en Render)
# ==========================================================
HOST = "0.0.0.0"
PORT = int(os.environ.get("PORT", "8000"))
TZ_NAME = os.environ.get("TZ_NAME", "America/Mexico_City")
DB_PATH = os.environ.get("DB_PATH", "portal_auth.db")

# Capa de solicitudes: clave secreta compartida SOLO con el ESP32
PORTAL_API_KEY = os.environ.get("PORTAL_API_KEY", "ESP32-CLAVE-SECRETA-2026")

# Credenciales del Administrador del panel en la nube
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "Admin2026!")

# Parámetros de seguridad
SESSION_TTL_SECONDS = 3600       # 1 hora de sesión para usuarios del portal
ADMIN_TTL_SECONDS = 7200         # 2 horas de sesión para el administrador
MAX_FAILED_ATTEMPTS = 5          # Intentos fallidos antes de bloqueo
FAILED_WINDOW_SECONDS = 300      # Ventana de 5 minutos
LOCKOUT_SECONDS = 120            # Bloqueo temporal de 2 minutos

DB_LOCK = threading.Lock()
SSE_LOCK = threading.Lock()
SSE_SUBSCRIBERS = []

ADMIN_SESSIONS = {}              # token -> timestamp de expiración
FAILED_LOGINS = {}               # username -> [timestamps]
LOCKED_UNTIL = {}                # username -> timestamp de fin de bloqueo


# ==========================================================
# UTILIDADES DE FECHA, SEGURIDAD Y BASE DE DATOS
# ==========================================================
def ahora_local_str() -> str:
    tz = timezone(timedelta(hours=-6))
    if ZoneInfo is not None:
        try:
            tz = ZoneInfo(TZ_NAME)
        except Exception:
            pass
    return datetime.now(tz).strftime("%Y-%m-%d %H:%M:%S")


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    if salt_hex is None:
        salt = secrets.token_bytes(16)
        salt_hex = salt.hex()
    else:
        salt = bytes.fromhex(salt_hex)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return dk.hex(), salt_hex


def verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    calc_hash, _ = hash_password(password, salt_hex)
    return hmac.compare_digest(calc_hash, stored_hash)


def validar_usuario(username: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", username))


def db_connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with DB_LOCK, db_connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                creado_en TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sesiones (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                creado_en TEXT NOT NULL,
                expira_ts REAL NOT NULL,
                activa INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS historial (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fecha_hora TEXT NOT NULL,
                username TEXT NOT NULL,
                evento TEXT NOT NULL,
                detalle TEXT NOT NULL,
                origen TEXT NOT NULL
            )
            """
        )
        conn.commit()


def notificar_sse() -> None:
    with SSE_LOCK:
        for q in list(SSE_SUBSCRIBERS):
            try:
                q.put_nowait("update")
            except queue.Full:
                pass


def registrar_evento(username: str, evento: str, detalle: str, origen: str = "ESP32-Portal") -> None:
    fecha = ahora_local_str()
    with DB_LOCK, db_connect() as conn:
        conn.execute(
            "INSERT INTO historial (fecha_hora, username, evento, detalle, origen) VALUES (?, ?, ?, ?, ?)",
            (fecha, username, evento, detalle, origen),
        )
        conn.commit()
    notificar_sse()


def obtener_datos_admin(filtro_usuario: str = "", filtro_evento: str = "") -> dict:
    ahora_ts = time.time()
    with DB_LOCK, db_connect() as conn:
        # Expirar sesiones viejas
        conn.execute("UPDATE sesiones SET activa = 0 WHERE activa = 1 AND expira_ts < ?", (ahora_ts,))
        conn.commit()

        sesiones_activas = [
            dict(row)
            for row in conn.execute(
                "SELECT username, creado_en FROM sesiones WHERE activa = 1 ORDER BY creado_en DESC"
            ).fetchall()
        ]
        total_usuarios = conn.execute("SELECT COUNT(*) AS c FROM usuarios").fetchone()["c"]

        query = "SELECT id, fecha_hora, username, evento, detalle, origen FROM historial WHERE 1=1"
        params = []
        if filtro_usuario:
            query += " AND LOWER(username) LIKE ?"
            params.append(f"%{filtro_usuario.lower()}%")
        if filtro_evento:
            query += " AND evento = ?"
            params.append(filtro_evento)
        query += " ORDER BY id DESC LIMIT 200"

        eventos = [dict(row) for row in conn.execute(query, params).fetchall()]

        conteos = {}
        for row in conn.execute("SELECT evento, COUNT(*) AS c FROM historial GROUP BY evento").fetchall():
            conteos[row["evento"]] = row["c"]

    return {
        "total_usuarios": total_usuarios,
        "sesiones_activas": sesiones_activas,
        "conteos": conteos,
        "eventos": eventos,
    }


# ==========================================================
# HTML DEL PANEL DE ADMINISTRADOR
# ==========================================================
HTML_ADMIN_LOGIN = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Admin — Control de Sesiones</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
    .card { background: #1e293b; padding: 2rem; border-radius: 12px; width: 100%; max-width: 360px; box-shadow: 0 10px 25px rgba(0,0,0,.4); }
    h1 { margin-top: 0; font-size: 1.35rem; color: #38bdf8; }
    label { display: block; margin: .8rem 0 .3rem; font-size: .9rem; color: #cbd5e1; }
    input { width: 100%; padding: .65rem; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #fff; box-sizing: border-box; }
    button { width: 100%; margin-top: 1.2rem; padding: .75rem; border: none; border-radius: 6px; background: #0284c7; color: #fff; font-weight: 600; cursor: pointer; }
    button:hover { background: #0369a1; }
    .err { background: #7f1d1d; color: #fecaca; padding: .6rem; border-radius: 6px; font-size: .85rem; margin-bottom: .8rem; display: {ERR_DISPLAY}; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Panel Administrador</h1>
    <p style="font-size:.85rem;color:#94a3b8;">Inicia sesión para consultar el historial en la nube.</p>
    <div class="err">{ERR_MSG}</div>
    <form method="POST" action="/admin/login">
      <label for="username">Usuario administrador</label>
      <input id="username" name="username" required autocomplete="username">
      <label for="password">Contraseña</label>
      <input id="password" name="password" type="password" required autocomplete="current-password">
      <button type="submit">Entrar al panel</button>
    </form>
  </div>
</body>
</html>
"""

HTML_ADMIN_DASHBOARD = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Historial de Accesos — Admin</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 1.5rem; }
    .wrap { max-width: 1100px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; margin-bottom: 1.5rem; }
    h1 { margin: 0; font-size: 1.5rem; color: #38bdf8; }
    .badge-live { background: #064e3b; color: #6ee7b7; padding: .35rem .7rem; border-radius: 999px; font-size: .8rem; font-weight: 600; }
    .btn-out { background: #dc2626; color: #fff; border: none; padding: .5rem .9rem; border-radius: 6px; cursor: pointer; font-weight: 600; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }
    .stat { background: #1e293b; padding: 1rem; border-radius: 10px; border: 1px solid #334155; }
    .stat small { color: #94a3b8; display: block; }
    .stat strong { font-size: 1.6rem; color: #f8fafc; }
    .panel { background: #1e293b; padding: 1rem; border-radius: 10px; border: 1px solid #334155; margin-bottom: 1.2rem; }
    .filters { display: flex; gap: .75rem; flex-wrap: wrap; margin-bottom: 1rem; }
    input, select { padding: .5rem .7rem; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #fff; }
    table { width: 100%; border-collapse: collapse; font-size: .9rem; }
    th, td { text-align: left; padding: .65rem; border-bottom: 1px solid #334155; }
    th { color: #94a3b8; font-weight: 600; }
    .tag { padding: .2rem .55rem; border-radius: 6px; font-size: .78rem; font-weight: 600; display: inline-block; }
    .ev-registro { background: #1e3a8a; color: #bfdbfe; }
    .ev-login_exitoso { background: #064e3b; color: #6ee7b7; }
    .ev-login_fallido { background: #7f1d1d; color: #fecaca; }
    .ev-bloqueo_fuerza_bruta { background: #9a3412; color: #fed7aa; }
    .ev-cambio_password { background: #581c87; color: #e9d5ff; }
    .ev-logout { background: #334155; color: #cbd5e1; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Control de Sesiones — Historial en la Nube</h1>
        <span class="badge-live" id="liveStatus">En vivo (SSE conectado)</span>
      </div>
      <form method="POST" action="/admin/logout">
        <button class="btn-out" type="submit">Cerrar sesión Admin</button>
      </form>
    </header>

    <div class="grid">
      <div class="stat"><small>Usuarios registrados</small><strong id="stUsers">0</strong></div>
      <div class="stat"><small>Sesiones activas ahora</small><strong id="stActive">0</strong></div>
      <div class="stat"><small>Inicios exitosos</small><strong id="stLogins">0</strong></div>
      <div class="stat"><small>Cambios de contraseña</small><strong id="stPwd">0</strong></div>
      <div class="stat"><small>Fallos / Bloqueos</small><strong id="stFails">0</strong></div>
    </div>

    <div class="panel">
      <strong>Sesiones conectadas actualmente:</strong>
      <div id="activeList" style="margin-top:.5rem;color:#94a3b8;font-size:.9rem;">Ninguna</div>
    </div>

    <div class="panel">
      <div class="filters">
        <input id="fUser" placeholder="Filtrar por usuario...">
        <select id="fEvent">
          <option value="">Todos los eventos</option>
          <option value="registro">Registro de usuario</option>
          <option value="login_exitoso">Inicio de sesión</option>
          <option value="cambio_password">Cambio de contraseña</option>
          <option value="logout">Desconexión (Logout)</option>
          <option value="login_fallido">Intento fallido</option>
          <option value="bloqueo_fuerza_bruta">Bloqueo fuerza bruta</option>
        </select>
      </div>
      <table>
        <thead>
          <tr><th>Fecha y Hora</th><th>Usuario</th><th>Evento</th><th>Detalle</th><th>Origen</th></tr>
        </thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
  </div>

  <script>
    const labels = {
      registro: "Registro",
      login_exitoso: "Inicio de sesión",
      login_fallido: "Acceso fallido",
      bloqueo_fuerza_bruta: "Bloqueo temporal",
      cambio_password: "Cambio de contraseña",
      logout: "Desconexión"
    };

    function esc(s) {
      return String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
    }

    async function cargar() {
      const u = encodeURIComponent(document.getElementById("fUser").value.trim());
      const e = encodeURIComponent(document.getElementById("fEvent").value);
      const res = await fetch(`/admin/api/historial?usuario=${u}&evento=${e}`);
      if (res.status === 401) { window.location.reload(); return; }
      const d = await res.json();

      document.getElementById("stUsers").textContent = d.total_usuarios;
      document.getElementById("stActive").textContent = d.sesiones_activas.length;
      document.getElementById("stLogins").textContent = d.conteos.login_exitoso || 0;
      document.getElementById("stPwd").textContent = d.conteos.cambio_password || 0;
      document.getElementById("stFails").textContent = (d.conteos.login_fallido || 0) + (d.conteos.bloqueo_fuerza_bruta || 0);

      const act = document.getElementById("activeList");
      act.innerHTML = d.sesiones_activas.length
        ? d.sesiones_activas.map(s => `<span class="tag ev-login_exitoso" style="margin-right:.4rem;">${esc(s.username)} (desde ${esc(s.creado_en)})</span>`).join("")
        : "Ningún usuario conectado actualmente.";

      const tb = document.getElementById("tbody");
      tb.innerHTML = d.eventos.length
        ? d.eventos.map(ev => `
          <tr>
            <td>${esc(ev.fecha_hora)}</td>
            <td><strong>${esc(ev.username)}</strong></td>
            <td><span class="tag ev-${esc(ev.evento)}">${esc(labels[ev.evento] || ev.evento)}</span></td>
            <td>${esc(ev.detalle)}</td>
            <td>${esc(ev.origen)}</td>
          </tr>`).join("")
        : `<tr><td colspan="5" style="color:#94a3b8;">Sin registros todavía.</td></tr>`;
    }

    document.getElementById("fUser").addEventListener("input", cargar);
    document.getElementById("fEvent").addEventListener("change", cargar);
    cargar();

    const sse = new EventSource("/admin/stream");
    sse.onmessage = () => cargar();
    sse.onerror = () => {
      document.getElementById("liveStatus").textContent = "Reconectando SSE...";
    };
    sse.onopen = () => {
      document.getElementById("liveStatus").textContent = "En vivo (SSE conectado)";
    };
  </script>
</body>
</html>
"""


# ==========================================================
# MANEJADOR HTTP
# ==========================================================
class PortalHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        print(f"[{ahora_local_str()}] {self.address_string()} - {format % args}", flush=True)

    def _send_json(self, status: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, content: str, extra_headers: list[tuple[str, str]] | None = None) -> None:
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 16384:
            return b""
        return self.rfile.read(length) if length > 0 else b""

    def _read_json(self) -> dict | None:
        try:
            raw = self._read_body()
            return json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            return None

    def _check_portal_key(self) -> bool:
        key = self.headers.get("X-Portal-Key", "")
        if not hmac.compare_digest(key, PORTAL_API_KEY):
            self._send_json(401, {"ok": False, "error": "Portal no autorizado (X-Portal-Key inválida)."})
            return False
        return True

    def _get_admin_token(self) -> str | None:
        raw_cookie = self.headers.get("Cookie", "")
        c = cookies.SimpleCookie()
        c.load(raw_cookie)
        morsel = c.get("admin_session")
        return morsel.value if morsel else None

    def _is_admin_logged(self) -> bool:
        tok = self._get_admin_token()
        if not tok:
            return False
        exp = ADMIN_SESSIONS.get(tok, 0)
        if exp < time.time():
            ADMIN_SESSIONS.pop(tok, None)
            return False
        return True

    def _validar_sesion_usuario(self, token: str) -> str | None:
        if not token:
            return None
        ahora_ts = time.time()
        with DB_LOCK, db_connect() as conn:
            row = conn.execute(
                "SELECT username, expira_ts, activa FROM sesiones WHERE token = ?",
                (token,),
            ).fetchone()
            if not row or row["activa"] != 1 or row["expira_ts"] < ahora_ts:
                if row and row["activa"] == 1:
                    conn.execute("UPDATE sesiones SET activa = 0 WHERE token = ?", (token,))
                    conn.commit()
                return None
            return row["username"]

    # ----------------- GET -----------------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/health":
            self._send_json(200, {"ok": True, "hora": ahora_local_str()})
            return

        if path == "/":
            if not self._is_admin_logged():
                page = HTML_ADMIN_LOGIN.replace("{ERR_DISPLAY}", "none").replace("{ERR_MSG}", "")
                self._send_html(200, page)
                return
            self._send_html(200, HTML_ADMIN_DASHBOARD)
            return

        if path == "/admin/api/historial":
            if not self._is_admin_logged():
                self._send_json(401, {"ok": False, "error": "Requiere sesión de administrador."})
                return
            qs = parse_qs(parsed.query)
            f_user = qs.get("usuario", [""])[0]
            f_event = qs.get("evento", [""])[0]
            self._send_json(200, obtener_datos_admin(f_user, f_event))
            return

        if path == "/admin/stream":
            if not self._is_admin_logged():
                self._send_json(401, {"ok": False, "error": "No autorizado."})
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            q: queue.Queue = queue.Queue(maxsize=20)
            with SSE_LOCK:
                SSE_SUBSCRIBERS.append(q)
            try:
                self.wfile.write(b": conectado\n\n")
                self.wfile.flush()
                while True:
                    try:
                        q.get(timeout=20)
                        self.wfile.write(b"data: update\n\n")
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                with SSE_LOCK:
                    if q in SSE_SUBSCRIBERS:
                        SSE_SUBSCRIBERS.remove(q)
            return

        self._send_json(404, {"ok": False, "error": "Ruta no encontrada."})

    # ----------------- POST -----------------
    def do_POST(self):
        path = urlparse(self.path).path

        # --- Login / Logout Administrador ---
        if path == "/admin/login":
            raw = self._read_body().decode("utf-8", errors="ignore")
            form = parse_qs(raw)
            user = form.get("username", [""])[0].strip()
            pwd = form.get("password", [""])[0]
            if hmac.compare_digest(user, ADMIN_USER) and hmac.compare_digest(pwd, ADMIN_PASSWORD):
                tok = secrets.token_urlsafe(32)
                ADMIN_SESSIONS[tok] = time.time() + ADMIN_TTL_SECONDS
                is_https = self.headers.get("X-Forwarded-Proto", "") == "https"
                cookie_val = f"admin_session={tok}; Path=/; HttpOnly; SameSite=Lax"
                if is_https:
                    cookie_val += "; Secure"
                self.send_response(302)
                self.send_header("Set-Cookie", cookie_val)
                self.send_header("Location", "/")
                self.end_headers()
            else:
                page = HTML_ADMIN_LOGIN.replace("{ERR_DISPLAY}", "block").replace(
                    "{ERR_MSG}", html.escape("Usuario o contraseña de administrador incorrectos.")
                )
                self._send_html(401, page)
            return

        if path == "/admin/logout":
            tok = self._get_admin_token()
            if tok:
                ADMIN_SESSIONS.pop(tok, None)
            self.send_response(302)
            self.send_header("Set-Cookie", "admin_session=; Path=/; Max-Age=0; HttpOnly")
            self.send_header("Location", "/")
            self.end_headers()
            return

        # --- API del Portal ESP32 (Capa de Solicitudes: X-Portal-Key obligatoria) ---
        if path.startswith("/api/portal/"):
            if not self._check_portal_key():
                return
            data = self._read_json()
            if data is None:
                self._send_json(400, {"ok": False, "error": "JSON inválido."})
                return

            if path == "/api/portal/register":
                self._handle_register(data)
            elif path == "/api/portal/login":
                self._handle_login(data)
            elif path == "/api/portal/change-password":
                self._handle_change_password(data)
            elif path == "/api/portal/logout":
                self._handle_logout(data)
            elif path == "/api/portal/me":
                self._handle_me(data)
            else:
                self._send_json(404, {"ok": False, "error": "Endpoint del portal no existe."})
            return

        self._send_json(404, {"ok": False, "error": "Ruta no encontrada."})

    # ----------------- LÓGICA DEL PORTAL -----------------
    def _handle_register(self, data: dict) -> None:
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))

        if not validar_usuario(username):
            self._send_json(400, {"ok": False, "error": "Usuario inválido (3-24 caracteres: letras, números, . _ -)."})
            return
        if len(password) < 6:
            self._send_json(400, {"ok": False, "error": "La contraseña debe tener al menos 6 caracteres."})
            return

        pwd_hash, salt_hex = hash_password(password)
        creado = ahora_local_str()
        try:
            with DB_LOCK, db_connect() as conn:
                conn.execute(
                    "INSERT INTO usuarios (username, password_hash, salt, creado_en) VALUES (?, ?, ?, ?)",
                    (username, pwd_hash, salt_hex, creado),
                )
                conn.commit()
        except sqlite3.IntegrityError:
            self._send_json(409, {"ok": False, "error": "Ese nombre de usuario ya existe."})
            return

        registrar_evento(username, "registro", "Cuenta creada desde el portal ESP32.")
        self._send_json(201, {"ok": True, "mensaje": f"Usuario '{username}' creado correctamente."})

    def _handle_login(self, data: dict) -> None:
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        ahora_ts = time.time()

        # Verificar bloqueo por fuerza bruta
        lock_exp = LOCKED_UNTIL.get(username, 0)
        if lock_exp > ahora_ts:
            restante = int(lock_exp - ahora_ts)
            self._send_json(429, {"ok": False, "error": f"Cuenta bloqueada temporalmente ({restante}s restantes)."})
            return

        with DB_LOCK, db_connect() as conn:
            row = conn.execute(
                "SELECT username, password_hash, salt FROM usuarios WHERE username = ?",
                (username,),
            ).fetchone()

        if not row or not verify_password(password, row["password_hash"], row["salt"]):
            intentos = [t for t in FAILED_LOGINS.get(username, []) if ahora_ts - t < FAILED_WINDOW_SECONDS]
            intentos.append(ahora_ts)
            FAILED_LOGINS[username] = intentos

            if len(intentos) >= MAX_FAILED_ATTEMPTS:
                LOCKED_UNTIL[username] = ahora_ts + LOCKOUT_SECONDS
                FAILED_LOGINS[username] = []
                registrar_evento(username or "(vacío)", "bloqueo_fuerza_bruta", f"Bloqueado {LOCKOUT_SECONDS}s tras {MAX_FAILED_ATTEMPTS} fallos.")
                self._send_json(429, {"ok": False, "error": "Demasiados intentos fallidos. Bloqueado 2 minutos."})
            else:
                registrar_evento(username or "(vacío)", "login_fallido", f"Credenciales incorrectas (intento {len(intentos)}/{MAX_FAILED_ATTEMPTS}).")
                self._send_json(401, {"ok": False, "error": "Usuario o contraseña incorrectos."})
            return

        # Login válido
        FAILED_LOGINS.pop(username, None)
        LOCKED_UNTIL.pop(username, None)
        token = secrets.token_urlsafe(24)
        creado = ahora_local_str()
        with DB_LOCK, db_connect() as conn:
            conn.execute(
                "INSERT INTO sesiones (token, username, creado_en, expira_ts, activa) VALUES (?, ?, ?, ?, 1)",
                (token, username, creado, ahora_ts + SESSION_TTL_SECONDS),
            )
            conn.commit()

        registrar_evento(username, "login_exitoso", "Sesión iniciada correctamente.")
        self._send_json(200, {"ok": True, "username": username, "token": token, "mensaje": "Bienvenido."})

    def _handle_change_password(self, data: dict) -> None:
        token = str(data.get("token", "")).strip()
        current_pwd = str(data.get("current_password", ""))
        new_pwd = str(data.get("new_password", ""))

        username = self._validar_sesion_usuario(token)
        if not username:
            self._send_json(401, {"ok": False, "error": "Sesión inválida o expirada. Inicia sesión de nuevo."})
            return
        if len(new_pwd) < 6:
            self._send_json(400, {"ok": False, "error": "La nueva contraseña debe tener al menos 6 caracteres."})
            return

        with DB_LOCK, db_connect() as conn:
            row = conn.execute(
                "SELECT password_hash, salt FROM usuarios WHERE username = ?",
                (username,),
            ).fetchone()
            if not row or not verify_password(current_pwd, row["password_hash"], row["salt"]):
                self._send_json(401, {"ok": False, "error": "La contraseña actual no coincide."})
                return

            new_hash, new_salt = hash_password(new_pwd)
            conn.execute(
                "UPDATE usuarios SET password_hash = ?, salt = ? WHERE username = ?",
                (new_hash, new_salt, username),
            )
            conn.commit()

        registrar_evento(username, "cambio_password", "El usuario actualizó su contraseña.")
        self._send_json(200, {"ok": True, "mensaje": "Contraseña actualizada correctamente."})

    def _handle_logout(self, data: dict) -> None:
        token = str(data.get("token", "")).strip()
        username = self._validar_sesion_usuario(token)
        if not username:
            self._send_json(401, {"ok": False, "error": "Sesión no activa o ya cerrada."})
            return

        with DB_LOCK, db_connect() as conn:
            conn.execute("UPDATE sesiones SET activa = 0 WHERE token = ?", (token,))
            conn.commit()

        registrar_evento(username, "logout", "El usuario cerró sesión y se desconectó del servidor.")
        self._send_json(200, {"ok": True, "mensaje": "Sesión cerrada correctamente."})

    def _handle_me(self, data: dict) -> None:
        token = str(data.get("token", "")).strip()
        username = self._validar_sesion_usuario(token)
        if not username:
            self._send_json(401, {"ok": False, "error": "Sesión inactiva."})
            return
        self._send_json(200, {"ok": True, "username": username})


if __name__ == "__main__":
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), PortalHandler)
    server.daemon_threads = True
    print(f"Servidor del Portal escuchando en http://{HOST}:{PORT}", flush=True)
    server.serve_forever()