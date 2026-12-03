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

# Parámetros de seguridad y cerradura
SESSION_TTL_SECONDS = 3600       # 1 hora de sesión para usuarios del portal
ADMIN_TTL_SECONDS = 7200         # 2 horas de sesión para el administrador
MAX_FAILED_ATTEMPTS = 5          # Intentos fallidos antes de bloqueo
FAILED_WINDOW_SECONDS = 300      # Ventana de 5 minutos
LOCKOUT_SECONDS = 120            # Bloqueo temporal de 2 minutos
LOCK_PULSE_SECONDS = 4           # Duración de apertura temporal (3-4 segundos)

DB_LOCK = threading.Lock()
SSE_LOCK = threading.Lock()
LOCK_CMD_LOCK = threading.Lock()
SSE_SUBSCRIBERS = []

ADMIN_SESSIONS = {}              # token -> timestamp de expiración
FAILED_LOGINS = {}               # username -> [timestamps]
LOCKED_UNTIL = {}                # username -> timestamp de fin de bloqueo

# Cola de órdenes remotas del admin y último estado reportado por el ESP32
COMANDOS_CERRADURA = []
ESP32_INFO = {
    "ultimo_contacto_ts": 0.0,
    "estado_cerradura": "desconocido",
}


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


def limpiar_origen(origen: object, default: str = "ESP32-Portal") -> str:
    val = str(origen or "").strip()
    if not val:
        return default
    return val[:40]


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
        conn.execute("UPDATE sesiones SET activa = 0 WHERE activa = 1 AND expira_ts < ?", (ahora_ts,))
        conn.commit()

        sesiones_activas = [
            dict(row)
            for row in conn.execute(
                "SELECT username, creado_en FROM sesiones WHERE activa = 1 ORDER BY creado_en DESC"
            ).fetchall()
        ]

        usuarios_rows = conn.execute(
            """
            SELECT u.id, u.username, u.creado_en,
                   (SELECT COUNT(*) FROM sesiones s WHERE s.username = u.username AND s.activa = 1) AS sesiones_activas
            FROM usuarios u
            ORDER BY u.id DESC
            """
        ).fetchall()

        usuarios = []
        for row in usuarios_rows:
            u = dict(row)
            lock_exp = LOCKED_UNTIL.get(u["username"], 0)
            u["bloqueado_seg"] = int(lock_exp - ahora_ts) if lock_exp > ahora_ts else 0
            usuarios.append(u)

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

    with LOCK_CMD_LOCK:
        ultimo_ts = ESP32_INFO["ultimo_contacto_ts"]
        hace_seg = int(ahora_ts - ultimo_ts) if ultimo_ts > 0 else -1
        cerradura = {
            "online": 0 <= hace_seg <= 15,
            "hace_seg": hace_seg,
            "estado": ESP32_INFO["estado_cerradura"],
            "pendientes": len(COMANDOS_CERRADURA),
        }

    return {
        "total_usuarios": len(usuarios),
        "sesiones_activas": sesiones_activas,
        "usuarios": usuarios,
        "conteos": conteos,
        "eventos": eventos,
        "cerradura": cerradura,
    }


# ==========================================================
# HTML DEL PANEL DE ADMINISTRADOR
# ==========================================================
HTML_ADMIN_LOGIN = r"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Admin — Control de Sesiones y Cerradura</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
    .card { background: #1e293b; padding: 2rem; border-radius: 12px; width: 100%; max-width: 360px; box-shadow: 0 10px 25px rgba(0,0,0,.4); border: 1px solid #334155; }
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
    <p style="font-size:.85rem;color:#94a3b8;">Inicia sesión para controlar la cerradura, gestionar usuarios y ver el historial.</p>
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

HTML_ADMIN_DASHBOARD = r"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Panel Administrador — Control de Sesiones y Cerradura</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 1.5rem; }
    .wrap { max-width: 1180px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; margin-bottom: 1.5rem; }
    h1 { margin: 0 0 .35rem; font-size: 1.5rem; color: #38bdf8; }
    h2 { margin: 0 0 .9rem; font-size: 1.1rem; color: #f8fafc; }
    .badge-live { background: #064e3b; color: #6ee7b7; padding: .35rem .7rem; border-radius: 999px; font-size: .8rem; font-weight: 600; display: inline-block; }
    .btn { border: none; padding: .5rem .85rem; border-radius: 6px; cursor: pointer; font-weight: 600; font-size: .85rem; color: #fff; }
    .btn:disabled { opacity: .6; cursor: not-allowed; }
    .btn-primary { background: #0284c7; }
    .btn-primary:hover:not(:disabled) { background: #0369a1; }
    .btn-success { background: #059669; }
    .btn-success:hover:not(:disabled) { background: #047857; }
    .btn-warn { background: #b45309; }
    .btn-warn:hover:not(:disabled) { background: #92400e; }
    .btn-danger { background: #dc2626; }
    .btn-danger:hover:not(:disabled) { background: #b91c1c; }
    .btn-ghost { background: #334155; color: #e2e8f0; }
    .btn-ghost:hover:not(:disabled) { background: #475569; }
    .btn-sm { padding: .32rem .6rem; font-size: .78rem; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }
    .stat { background: #1e293b; padding: 1rem; border-radius: 10px; border: 1px solid #334155; }
    .stat small { color: #94a3b8; display: block; }
    .stat strong { font-size: 1.6rem; color: #f8fafc; }
    .panel { background: #1e293b; padding: 1.15rem; border-radius: 10px; border: 1px solid #334155; margin-bottom: 1.25rem; }
    .lock-row { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; }
    .lock-meta { display: flex; gap: .6rem; flex-wrap: wrap; align-items: center; }
    .filters, .inline-form { display: flex; gap: .65rem; flex-wrap: wrap; align-items: center; margin-bottom: 1rem; }
    input, select { padding: .52rem .75rem; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #fff; font-size: .9rem; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: .88rem; }
    th, td { text-align: left; padding: .65rem; border-bottom: 1px solid #334155; vertical-align: middle; }
    th { color: #94a3b8; font-weight: 600; }
    .actions { display: flex; gap: .4rem; flex-wrap: wrap; }
    .tag { padding: .2rem .55rem; border-radius: 6px; font-size: .76rem; font-weight: 600; display: inline-block; }
    .ev-registro { background: #1e3a8a; color: #bfdbfe; }
    .ev-login_exitoso { background: #064e3b; color: #6ee7b7; }
    .ev-login_fallido { background: #7f1d1d; color: #fecaca; }
    .ev-bloqueo_fuerza_bruta { background: #9a3412; color: #fed7aa; }
    .ev-cambio_password { background: #581c87; color: #e9d5ff; }
    .ev-logout { background: #334155; color: #cbd5e1; }
    .ev-apertura_usuario { background: #065f46; color: #a7f3d0; border: 1px solid #10b981; }
    .ev-apertura_admin { background: #0369a1; color: #bae6fd; border: 1px solid #38bdf8; }
    .ev-cierre_admin { background: #3f3f46; color: #e4e4e7; border: 1px solid #71717a; }
    .ev-admin_crear_usuario { background: #0c4a6e; color: #7dd3fc; }
    .ev-admin_editar_usuario { background: #713f12; color: #fde68a; }
    .ev-admin_eliminar_usuario { background: #881337; color: #fecdd3; }
    .ev-admin_forzar_logout { background: #4c1d95; color: #ddd6fe; }
    .msg { padding: .7rem .85rem; border-radius: 8px; font-size: .86rem; margin-bottom: 1rem; display: none; }
    .msg.ok { background: #064e3b; color: #6ee7b7; border: 1px solid #10b981; display: block; }
    .msg.err { background: #7f1d1d; color: #fecaca; border: 1px solid #ef4444; display: block; }
    .hint { font-size: .8rem; color: #94a3b8; margin: -.5rem 0 1rem; }
    .modal-backdrop { position: fixed; inset: 0; background: rgba(2,6,23,.75); display: none; justify-content: center; align-items: center; padding: 1rem; z-index: 50; }
    .modal-backdrop.open { display: flex; }
    .modal { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 1.4rem; width: 100%; max-width: 420px; box-shadow: 0 20px 40px rgba(0,0,0,.5); }
    .modal label { display: block; margin: .75rem 0 .25rem; font-size: .85rem; color: #cbd5e1; }
    .modal input { width: 100%; }
    .modal-footer { display: flex; justify-content: flex-end; gap: .6rem; margin-top: 1.2rem; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Control de Sesiones y Cerradura — Panel Admin</h1>
        <span class="badge-live" id="liveStatus">En vivo (SSE conectado)</span>
      </div>
      <form method="POST" action="/admin/logout">
        <button class="btn btn-danger" type="submit">Cerrar sesión Admin</button>
      </form>
    </header>

    <div class="grid">
      <div class="stat"><small>Usuarios registrados</small><strong id="stUsers">0</strong></div>
      <div class="stat"><small>Sesiones activas</small><strong id="stActive">0</strong></div>
      <div class="stat"><small>Aperturas cerradura</small><strong id="stOpens">0</strong></div>
      <div class="stat"><small>Inicios exitosos</small><strong id="stLogins">0</strong></div>
      <div class="stat"><small>Cambios de contraseña</small><strong id="stPwd">0</strong></div>
      <div class="stat"><small>Fallos / Bloqueos</small><strong id="stFails">0</strong></div>
    </div>

    <!-- CONTROL REMOTO DE CERRADURA -->
    <div class="panel">
      <h2>Control Remoto de Cerradura (LED ESP32)</h2>
      <div id="lockMsg" class="msg" role="alert"></div>
      <div class="lock-row">
        <div class="lock-meta">
          <span class="tag ev-logout" id="espOnlineBadge">ESP32: sin conexión aún</span>
          <span class="tag ev-logout" id="lockStateBadge">Cerradura: desconocido</span>
          <span style="font-size:.82rem;color:#94a3b8;" id="lockPendingText"></span>
        </div>
        <div class="actions">
          <button class="btn btn-success" id="btnLockPulse" type="button" onclick="controlCerradura('pulso')">Abrir cerradura (4 seg)</button>
          <button class="btn btn-warn" id="btnLockOpen" type="button" onclick="controlCerradura('abrir')">Mantener abierta</button>
          <button class="btn btn-danger" id="btnLockClose" type="button" onclick="controlCerradura('cerrar')">Cerrar ahora</button>
        </div>
      </div>
      <p class="hint" style="margin:.75rem 0 0;">Las órdenes remotas se ejecutan en el ESP32 en menos de 4 segundos y quedan registradas en el historial.</p>
    </div>

    <div class="panel">
      <strong>Sesiones conectadas actualmente:</strong>
      <div id="activeList" style="margin-top:.55rem;color:#94a3b8;font-size:.9rem;">Ninguna</div>
    </div>

    <!-- GESTIÓN DE USUARIOS -->
    <div class="panel">
      <h2>Gestión de Usuarios</h2>
      <div id="adminMsg" class="msg" role="alert"></div>

      <form class="inline-form" id="createUserForm" onsubmit="crearUsuario(event)">
        <input id="newUser" placeholder="Nuevo usuario (3-24 caracteres)" required>
        <input id="newPass" type="password" placeholder="Contraseña inicial (mín. 6)" required>
        <button class="btn btn-primary" id="btnCreateUser" type="submit">+ Crear usuario</button>
      </form>
      <p class="hint">Los usuarios creados aquí podrán iniciar sesión directamente desde el portal del ESP32 y accionar su apertura personal.</p>

      <div class="filters">
        <input id="fUserTable" placeholder="Buscar usuario registrado...">
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Usuario</th>
              <th>Fecha de registro</th>
              <th>Estado</th>
              <th>Acciones</th>
            </tr>
          </thead>
          <tbody id="usersTbody"></tbody>
        </table>
      </div>
    </div>

    <!-- HISTORIAL -->
    <div class="panel">
      <h2>Historial de Movimientos</h2>
      <div class="filters">
        <input id="fUser" placeholder="Filtrar historial por usuario...">
        <select id="fEvent">
          <option value="">Todos los eventos</option>
          <option value="apertura_usuario">Apertura de cerradura (Usuario)</option>
          <option value="apertura_admin">Apertura de cerradura (Admin)</option>
          <option value="cierre_admin">Cierre de cerradura (Admin)</option>
          <option value="registro">Registro (Portal)</option>
          <option value="login_exitoso">Inicio de sesión</option>
          <option value="cambio_password">Cambio de contraseña</option>
          <option value="logout">Desconexión (Logout)</option>
          <option value="login_fallido">Intento fallido</option>
          <option value="bloqueo_fuerza_bruta">Bloqueo fuerza bruta</option>
          <option value="admin_crear_usuario">Admin: Usuario creado</option>
          <option value="admin_editar_usuario">Admin: Usuario editado</option>
          <option value="admin_eliminar_usuario">Admin: Usuario eliminado</option>
          <option value="admin_forzar_logout">Admin: Sesión cerrada / Desbloqueo</option>
        </select>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Fecha y Hora</th><th>Usuario</th><th>Evento</th><th>Detalle</th><th>Origen</th></tr>
          </thead>
          <tbody id="tbody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- MODAL EDITAR USUARIO -->
  <div class="modal-backdrop" id="editModal">
    <div class="modal">
      <h2 style="margin-bottom:.3rem;">Editar usuario</h2>
      <p class="hint" style="margin:0 0 .8rem;">Puedes cambiar el nombre de usuario, asignar una nueva contraseña o ambos.</p>
      <form id="editUserForm" onsubmit="guardarEdicion(event)">
        <input type="hidden" id="editId">
        <label for="editUsername">Nombre de usuario</label>
        <input id="editUsername" required>
        <label for="editPassword">Nueva contraseña (déjalo vacío para no cambiarla)</label>
        <input id="editPassword" type="password" placeholder="Mínimo 6 caracteres">
        <div class="modal-footer">
          <button class="btn btn-ghost" type="button" onclick="cerrarModal()">Cancelar</button>
          <button class="btn btn-primary" id="btnSaveEdit" type="submit">Guardar cambios</button>
        </div>
      </form>
    </div>
  </div>

  <script>
    const labels = {
      apertura_usuario: "Apertura (Usuario)",
      apertura_admin: "Apertura (Admin)",
      cierre_admin: "Cierre (Admin)",
      registro: "Registro",
      login_exitoso: "Inicio de sesión",
      login_fallido: "Acceso fallido",
      bloqueo_fuerza_bruta: "Bloqueo temporal",
      cambio_password: "Cambio de contraseña",
      logout: "Desconexión",
      admin_crear_usuario: "Admin: Creado",
      admin_editar_usuario: "Admin: Editado",
      admin_eliminar_usuario: "Admin: Eliminado",
      admin_forzar_logout: "Admin: Desconectado"
    };

    let usuariosCache = [];

    function esc(s) {
      return String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
    }

    function showBoxMsg(boxId, text, ok) {
      const box = document.getElementById(boxId);
      box.textContent = text;
      box.className = "msg " + (ok ? "ok" : "err");
    }

    async function adminPost(url, payload) {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      if (res.status === 401) { window.location.reload(); return null; }
      return await res.json();
    }

    function renderCerradura(c) {
      if (!c) return;
      const onlineEl = document.getElementById("espOnlineBadge");
      const stateEl = document.getElementById("lockStateBadge");
      const pendEl = document.getElementById("lockPendingText");

      if (c.online) {
        onlineEl.textContent = `ESP32 en línea (hace ${c.hace_seg}s)`;
        onlineEl.className = "tag ev-login_exitoso";
      } else {
        onlineEl.textContent = c.hace_seg >= 0 ? `ESP32 sin señal (hace ${c.hace_seg}s)` : "ESP32: sin conexión aún";
        onlineEl.className = "tag ev-login_fallido";
      }

      if (c.estado === "abierta") {
        stateEl.textContent = "Cerradura: ABIERTA (LED encendido)";
        stateEl.className = "tag ev-apertura_usuario";
      } else if (c.estado === "cerrada") {
        stateEl.textContent = "Cerradura: CERRADA (LED apagado)";
        stateEl.className = "tag ev-logout";
      } else {
        stateEl.textContent = "Cerradura: sin reporte";
        stateEl.className = "tag ev-logout";
      }

      pendEl.textContent = c.pendientes > 0 ? `Órdenes pendientes de entrega: ${c.pendientes}` : "";
    }

    function renderUsuarios() {
      const filtro = document.getElementById("fUserTable").value.trim().toLowerCase();
      const lista = filtro
        ? usuariosCache.filter(u => u.username.toLowerCase().includes(filtro))
        : usuariosCache;

      const tb = document.getElementById("usersTbody");
      if (!lista.length) {
        tb.innerHTML = `<tr><td colspan="5" style="color:#94a3b8;">No hay usuarios que coincidan.</td></tr>`;
        return;
      }

      tb.innerHTML = lista.map(u => {
        let estadoHtml = `<span class="tag ev-logout">Desconectado</span>`;
        if (u.bloqueado_seg > 0) {
          estadoHtml = `<span class="tag ev-bloqueo_fuerza_bruta">Bloqueado (${u.bloqueado_seg}s)</span>`;
        } else if (u.sesiones_activas > 0) {
          estadoHtml = `<span class="tag ev-login_exitoso">Conectado (${u.sesiones_activas})</span>`;
        }

        const btnDesconectar = (u.sesiones_activas > 0 || u.bloqueado_seg > 0)
          ? `<button class="btn btn-warn btn-sm" type="button" onclick="forzarDesconexion(${u.id})">${u.bloqueado_seg > 0 ? "Desbloquear" : "Desconectar"}</button>`
          : "";

        return `
          <tr>
            <td>#${u.id}</td>
            <td><strong>${esc(u.username)}</strong></td>
            <td>${esc(u.creado_en)}</td>
            <td>${estadoHtml}</td>
            <td>
              <div class="actions">
                <button class="btn btn-primary btn-sm" type="button" onclick="abrirModal(${u.id})">Editar</button>
                ${btnDesconectar}
                <button class="btn btn-danger btn-sm" type="button" onclick="eliminarUsuario(${u.id})">Eliminar</button>
              </div>
            </td>
          </tr>`;
      }).join("");
    }

    async function cargar() {
      const u = encodeURIComponent(document.getElementById("fUser").value.trim());
      const e = encodeURIComponent(document.getElementById("fEvent").value);
      const res = await fetch(`/admin/api/historial?usuario=${u}&evento=${e}`);
      if (res.status === 401) { window.location.reload(); return; }
      const d = await res.json();

      document.getElementById("stUsers").textContent = d.total_usuarios;
      document.getElementById("stActive").textContent = d.sesiones_activas.length;
      document.getElementById("stOpens").textContent = (d.conteos.apertura_usuario || 0) + (d.conteos.apertura_admin || 0);
      document.getElementById("stLogins").textContent = d.conteos.login_exitoso || 0;
      document.getElementById("stPwd").textContent = d.conteos.cambio_password || 0;
      document.getElementById("stFails").textContent = (d.conteos.login_fallido || 0) + (d.conteos.bloqueo_fuerza_bruta || 0);

      renderCerradura(d.cerradura);

      const act = document.getElementById("activeList");
      act.innerHTML = d.sesiones_activas.length
        ? d.sesiones_activas.map(s => `<span class="tag ev-login_exitoso" style="margin:.2rem .4rem .2rem 0;">${esc(s.username)} (desde ${esc(s.creado_en)})</span>`).join("")
        : "Ningún usuario conectado actualmente.";

      usuariosCache = d.usuarios || [];
      renderUsuarios();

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

    async function controlCerradura(accion) {
      const btns = ["btnLockPulse", "btnLockOpen", "btnLockClose"].map(id => document.getElementById(id));
      btns.forEach(b => b.disabled = true);
      try {
        const data = await adminPost("/admin/api/cerradura", { accion });
        if (!data) return;
        showBoxMsg("lockMsg", data.mensaje || data.error || "Orden procesada.", Boolean(data.ok));
        cargar();
      } finally {
        btns.forEach(b => b.disabled = false);
      }
    }

    async function crearUsuario(ev) {
      ev.preventDefault();
      const btn = document.getElementById("btnCreateUser");
      const username = document.getElementById("newUser").value.trim();
      const password = document.getElementById("newPass").value;
      btn.disabled = true;
      try {
        const data = await adminPost("/admin/api/usuarios/crear", { username, password });
        if (!data) return;
        showBoxMsg("adminMsg", data.mensaje || data.error || "Operación completada.", Boolean(data.ok));
        if (data.ok) {
          document.getElementById("createUserForm").reset();
          cargar();
        }
      } finally {
        btn.disabled = false;
      }
    }

    function abrirModal(id) {
      const u = usuariosCache.find(x => x.id === id);
      if (!u) return;
      document.getElementById("editId").value = u.id;
      document.getElementById("editUsername").value = u.username;
      document.getElementById("editPassword").value = "";
      document.getElementById("editModal").classList.add("open");
    }

    function cerrarModal() {
      document.getElementById("editModal").classList.remove("open");
    }

    async function guardarEdicion(ev) {
      ev.preventDefault();
      const btn = document.getElementById("btnSaveEdit");
      const id = Number(document.getElementById("editId").value);
      const username = document.getElementById("editUsername").value.trim();
      const new_password = document.getElementById("editPassword").value;
      btn.disabled = true;
      try {
        const data = await adminPost("/admin/api/usuarios/editar", { id, username, new_password });
        if (!data) return;
        showBoxMsg("adminMsg", data.mensaje || data.error || "Operación completada.", Boolean(data.ok));
        if (data.ok) {
          cerrarModal();
          cargar();
        }
      } finally {
        btn.disabled = false;
      }
    }

    async function forzarDesconexion(id) {
      const u = usuariosCache.find(x => x.id === id);
      if (!u) return;
      const data = await adminPost("/admin/api/usuarios/desconectar", { id });
      if (!data) return;
      showBoxMsg("adminMsg", data.mensaje || data.error || "Operación completada.", Boolean(data.ok));
      cargar();
    }

    async function eliminarUsuario(id) {
      const u = usuariosCache.find(x => x.id === id);
      if (!u) return;
      if (!confirm(`¿Seguro que deseas eliminar al usuario "${u.username}"? Se cerrarán sus sesiones activas y ya no podrá acceder.`)) {
        return;
      }
      const data = await adminPost("/admin/api/usuarios/eliminar", { id });
      if (!data) return;
      showBoxMsg("adminMsg", data.mensaje || data.error || "Operación completada.", Boolean(data.ok));
      cargar();
    }

    document.getElementById("fUser").addEventListener("input", cargar);
    document.getElementById("fEvent").addEventListener("change", cargar);
    document.getElementById("fUserTable").addEventListener("input", renderUsuarios);
    document.getElementById("editModal").addEventListener("click", (ev) => {
      if (ev.target.id === "editModal") cerrarModal();
    });

    cargar();
    setInterval(cargar, 10000);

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
        if getattr(self, "path", "") == "/api/portal/poll-cerradura":
            return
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

        # --- Control de cerradura del Administrador ---
        if path == "/admin/api/cerradura":
            if not self._is_admin_logged():
                self._send_json(401, {"ok": False, "error": "Sesión de administrador requerida."})
                return
            data = self._read_json()
            if data is None:
                self._send_json(400, {"ok": False, "error": "JSON inválido."})
                return
            self._handle_admin_lock(data)
            return

        # --- API de Gestión de Usuarios del Administrador ---
        if path.startswith("/admin/api/usuarios/"):
            if not self._is_admin_logged():
                self._send_json(401, {"ok": False, "error": "Sesión de administrador requerida."})
                return
            data = self._read_json()
            if data is None:
                self._send_json(400, {"ok": False, "error": "JSON inválido."})
                return

            if path == "/admin/api/usuarios/crear":
                self._handle_admin_create_user(data)
            elif path == "/admin/api/usuarios/editar":
                self._handle_admin_edit_user(data)
            elif path == "/admin/api/usuarios/eliminar":
                self._handle_admin_delete_user(data)
            elif path == "/admin/api/usuarios/desconectar":
                self._handle_admin_force_logout(data)
            else:
                self._send_json(404, {"ok": False, "error": "Acción de administración no encontrada."})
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
            elif path == "/api/portal/unlock":
                self._handle_portal_unlock(data)
            elif path == "/api/portal/poll-cerradura":
                self._handle_poll_cerradura(data)
            else:
                self._send_json(404, {"ok": False, "error": "Endpoint del portal no existe."})
            return

        self._send_json(404, {"ok": False, "error": "Ruta no encontrada."})

    # ----------------- CONTROL DE CERRADURA (ADMIN Y ESP32) -----------------
    def _handle_admin_lock(self, data: dict) -> None:
        accion = str(data.get("accion", "")).strip().lower()
        if accion not in ("pulso", "abrir", "cerrar"):
            self._send_json(400, {"ok": False, "error": "Acción de cerradura no válida."})
            return

        cmd = {
            "accion": accion,
            "duracion": LOCK_PULSE_SECONDS,
            "por": ADMIN_USER,
        }
        with LOCK_CMD_LOCK:
            COMANDOS_CERRADURA.append(cmd)
            if len(COMANDOS_CERRADURA) > 10:
                COMANDOS_CERRADURA.pop(0)

        if accion == "pulso":
            registrar_evento(
                ADMIN_USER,
                "apertura_admin",
                f"El administrador abrió la cerradura de forma remota ({LOCK_PULSE_SECONDS} s).",
                origen="Panel-Admin",
            )
            msg = f"Orden enviada: el ESP32 abrirá la cerradura por {LOCK_PULSE_SECONDS} segundos."
        elif accion == "abrir":
            registrar_evento(
                ADMIN_USER,
                "apertura_admin",
                "El administrador dejó la cerradura abierta manualmente.",
                origen="Panel-Admin",
            )
            msg = "Orden enviada: la cerradura permanecerá abierta hasta que la cierres."
        else:
            registrar_evento(
                ADMIN_USER,
                "cierre_admin",
                "El administrador cerró la cerradura manualmente.",
                origen="Panel-Admin",
            )
            msg = "Orden enviada: el ESP32 cerrará la cerradura de inmediato."

        self._send_json(200, {"ok": True, "mensaje": msg})

    def _handle_portal_unlock(self, data: dict) -> None:
        token = str(data.get("token", "")).strip()
        origen = limpiar_origen(data.get("origen"))
        username = self._validar_sesion_usuario(token)
        if not username:
            self._send_json(401, {"ok": False, "error": "Tu sesión expiró o fue cerrada. Inicia sesión de nuevo."})
            return

        registrar_evento(
            username,
            "apertura_usuario",
            f"Apertura personal de cerradura ({LOCK_PULSE_SECONDS} s).",
            origen=origen,
        )
        self._send_json(
            200,
            {
                "ok": True,
                "username": username,
                "duracion": LOCK_PULSE_SECONDS,
                "mensaje": f"Cerradura abierta para '{username}' por {LOCK_PULSE_SECONDS} segundos.",
            },
        )

    def _handle_poll_cerradura(self, data: dict) -> None:
        estado = str(data.get("estado_cerradura", "desconocido")).strip().lower()
        if estado not in ("abierta", "cerrada"):
            estado = "desconocido"

        ahora_ts = time.time()
        notificar = False
        cmd = None

        with LOCK_CMD_LOCK:
            estaba_offline = (ahora_ts - ESP32_INFO["ultimo_contacto_ts"]) > 15
            cambio_estado = ESP32_INFO["estado_cerradura"] != estado
            ESP32_INFO["ultimo_contacto_ts"] = ahora_ts
            ESP32_INFO["estado_cerradura"] = estado
            if COMANDOS_CERRADURA:
                cmd = COMANDOS_CERRADURA.pop(0)
                notificar = True
            if estaba_offline or cambio_estado:
                notificar = True

        if notificar:
            notificar_sse()

        self._send_json(200, {"ok": True, "comando": cmd})

    # ----------------- GESTIÓN DE USUARIOS (ADMIN) -----------------
    def _handle_admin_create_user(self, data: dict) -> None:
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
            self._send_json(409, {"ok": False, "error": f"El usuario '{username}' ya existe."})
            return

        registrar_evento(
            username,
            "admin_crear_usuario",
            "Cuenta creada directamente por el administrador.",
            origen="Panel-Admin",
        )
        self._send_json(201, {"ok": True, "mensaje": f"Usuario '{username}' creado. Ya puede iniciar sesión en el portal."})

    def _handle_admin_edit_user(self, data: dict) -> None:
        try:
            user_id = int(data.get("id", 0))
        except (TypeError, ValueError):
            self._send_json(400, {"ok": False, "error": "ID de usuario inválido."})
            return

        new_username = str(data.get("username", "")).strip()
        new_password = str(data.get("new_password", ""))

        if not validar_usuario(new_username):
            self._send_json(400, {"ok": False, "error": "Usuario inválido (3-24 caracteres: letras, números, . _ -)."})
            return
        if new_password and len(new_password) < 6:
            self._send_json(400, {"ok": False, "error": "La nueva contraseña debe tener al menos 6 caracteres."})
            return

        cambios = []
        with DB_LOCK, db_connect() as conn:
            row = conn.execute("SELECT id, username FROM usuarios WHERE id = ?", (user_id,)).fetchone()
            if not row:
                self._send_json(404, {"ok": False, "error": "El usuario no existe."})
                return

            old_username = row["username"]
            cambia_nombre = new_username != old_username
            cambia_pass = bool(new_password)

            if not cambia_nombre and not cambia_pass:
                self._send_json(400, {"ok": False, "error": "No se detectaron cambios (modifica el nombre o escribe una nueva contraseña)."})
                return

            if cambia_nombre:
                existe = conn.execute(
                    "SELECT id FROM usuarios WHERE username = ? AND id != ?",
                    (new_username, user_id),
                ).fetchone()
                if existe:
                    self._send_json(409, {"ok": False, "error": f"El nombre de usuario '{new_username}' ya está en uso."})
                    return

            if cambia_pass:
                pwd_hash, salt_hex = hash_password(new_password)
                conn.execute(
                    "UPDATE usuarios SET username = ?, password_hash = ?, salt = ? WHERE id = ?",
                    (new_username, pwd_hash, salt_hex, user_id),
                )
                cambios.append("contraseña restablecida")
            else:
                conn.execute("UPDATE usuarios SET username = ? WHERE id = ?", (new_username, user_id))

            if cambia_nombre:
                conn.execute("UPDATE sesiones SET username = ? WHERE username = ?", (new_username, old_username))
                FAILED_LOGINS.pop(old_username, None)
                LOCKED_UNTIL.pop(old_username, None)
                cambios.insert(0, f"renombrado de '{old_username}' a '{new_username}'")

            conn.commit()

        detalle = "Modificado por el administrador: " + ", ".join(cambios) + "."
        registrar_evento(new_username, "admin_editar_usuario", detalle, origen="Panel-Admin")
        self._send_json(200, {"ok": True, "mensaje": f"Usuario '{new_username}' actualizado correctamente."})

    def _handle_admin_delete_user(self, data: dict) -> None:
        try:
            user_id = int(data.get("id", 0))
        except (TypeError, ValueError):
            self._send_json(400, {"ok": False, "error": "ID de usuario inválido."})
            return

        with DB_LOCK, db_connect() as conn:
            row = conn.execute("SELECT username FROM usuarios WHERE id = ?", (user_id,)).fetchone()
            if not row:
                self._send_json(404, {"ok": False, "error": "El usuario no existe."})
                return

            username = row["username"]
            conn.execute("UPDATE sesiones SET activa = 0 WHERE username = ?", (username,))
            conn.execute("DELETE FROM usuarios WHERE id = ?", (user_id,))
            conn.commit()
            FAILED_LOGINS.pop(username, None)
            LOCKED_UNTIL.pop(username, None)

        registrar_evento(
            username,
            "admin_eliminar_usuario",
            "Usuario eliminado y sesiones revocadas por el administrador.",
            origen="Panel-Admin",
        )
        self._send_json(200, {"ok": True, "mensaje": f"Usuario '{username}' eliminado correctamente."})

    def _handle_admin_force_logout(self, data: dict) -> None:
        try:
            user_id = int(data.get("id", 0))
        except (TypeError, ValueError):
            self._send_json(400, {"ok": False, "error": "ID de usuario inválido."})
            return

        with DB_LOCK, db_connect() as conn:
            row = conn.execute("SELECT username FROM usuarios WHERE id = ?", (user_id,)).fetchone()
            if not row:
                self._send_json(404, {"ok": False, "error": "El usuario no existe."})
                return

            username = row["username"]
            cur = conn.execute("UPDATE sesiones SET activa = 0 WHERE username = ? AND activa = 1", (username,))
            cerradas = cur.rowcount
            conn.commit()
            estaba_bloqueado = LOCKED_UNTIL.pop(username, 0) > time.time()
            FAILED_LOGINS.pop(username, None)

        acciones = []
        if cerradas > 0:
            acciones.append(f"{cerradas} sesión(es) cerrada(s)")
        if estaba_bloqueado:
            acciones.append("bloqueo temporal levantado")
        if not acciones:
            acciones.append("sin sesiones ni bloqueos activos")

        detalle = "Acción del administrador: " + ", ".join(acciones) + "."
        registrar_evento(username, "admin_forzar_logout", detalle, origen="Panel-Admin")
        self._send_json(200, {"ok": True, "mensaje": f"Listo sobre '{username}': " + ", ".join(acciones) + "."})

    # ----------------- LÓGICA DEL PORTAL (ESP32) -----------------
    def _handle_register(self, data: dict) -> None:
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        origen = limpiar_origen(data.get("origen"))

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

        registrar_evento(username, "registro", "Cuenta creada desde el portal ESP32.", origen=origen)
        self._send_json(201, {"ok": True, "mensaje": f"Usuario '{username}' creado correctamente."})

    def _handle_login(self, data: dict) -> None:
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        origen = limpiar_origen(data.get("origen"))
        ahora_ts = time.time()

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
                registrar_evento(
                    username or "(vacío)",
                    "bloqueo_fuerza_bruta",
                    f"Bloqueado {LOCKOUT_SECONDS}s tras {MAX_FAILED_ATTEMPTS} fallos.",
                    origen=origen,
                )
                self._send_json(429, {"ok": False, "error": "Demasiados intentos fallidos. Bloqueado 2 minutos."})
            else:
                registrar_evento(
                    username or "(vacío)",
                    "login_fallido",
                    f"Credenciales incorrectas (intento {len(intentos)}/{MAX_FAILED_ATTEMPTS}).",
                    origen=origen,
                )
                self._send_json(401, {"ok": False, "error": "Usuario o contraseña incorrectos."})
            return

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

        registrar_evento(username, "login_exitoso", "Sesión iniciada correctamente.", origen=origen)
        self._send_json(200, {"ok": True, "username": username, "token": token, "mensaje": "Bienvenido."})

    def _handle_change_password(self, data: dict) -> None:
        token = str(data.get("token", "")).strip()
        current_pwd = str(data.get("current_password", ""))
        new_pwd = str(data.get("new_password", ""))
        origen = limpiar_origen(data.get("origen"))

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

        registrar_evento(username, "cambio_password", "El usuario actualizó su contraseña.", origen=origen)
        self._send_json(200, {"ok": True, "mensaje": "Contraseña actualizada correctamente."})

    def _handle_logout(self, data: dict) -> None:
        token = str(data.get("token", "")).strip()
        origen = limpiar_origen(data.get("origen"))
        username = self._validar_sesion_usuario(token)
        if not username:
            self._send_json(401, {"ok": False, "error": "Sesión no activa o ya cerrada."})
            return

        with DB_LOCK, db_connect() as conn:
            conn.execute("UPDATE sesiones SET activa = 0 WHERE token = ?", (token,))
            conn.commit()

        registrar_evento(username, "logout", "El usuario cerró sesión y se desconectó del servidor.", origen=origen)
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
