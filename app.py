"""Sistem Inventaris Restoran - Secure Containerized Web Application.

Aplikasi manajemen inventaris restoran berbasis Flask dan SQLite dengan
penerapan kontrol keamanan Zero Trust: hashing password Werkzeug, session
hardening, RBAC di backend, secret management via environment variable,
parameterized SQL query, proteksi CSRF, HTTP security headers, serta audit
logging ke database dan stdout.
"""

from __future__ import annotations

import hmac
import logging
import math
import os
import random
import secrets
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    render_template_string,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# ------------------------------------------------------------------------------
# Konstanta aplikasi
# ------------------------------------------------------------------------------

CATEGORIES: tuple[str, ...] = ("Daging", "Sayur", "Bumbu", "Minuman", "Lainnya")
SUGGESTED_UNITS: tuple[str, ...] = (
    "kg",
    "gram",
    "liter",
    "ml",
    "botol",
    "ikat",
    "pcs",
    "pack",
)
TX_TYPES: dict[str, str] = {
    "IN": "Stok Masuk (Restock)",
    "OUT": "Stok Keluar (Pemakaian Dapur)",
}
AUDIT_ACTIONS: tuple[str, ...] = (
    "LOGIN_SUCCESS",
    "LOGIN_FAILED",
    "LOGOUT",
    "ACCESS_DENIED",
    "CREATE_ITEM",
    "UPDATE_ITEM",
    "DELETE_ITEM",
    "STOCK_TX",
    "INIT_DB",
)

WIB = timezone(timedelta(hours=7))

REQUIRED_ENV_VARS: tuple[str, ...] = (
    "FLASK_SECRET_KEY",
    "ADMIN_USERNAME",
    "ADMIN_PASSWORD",
    "STAFF_USERNAME",
    "STAFF_PASSWORD",
)

GENERIC_ERROR_TEMPLATE = """{% extends "base.html" %}
{% block title %}{{ title }} - Sistem Inventaris Restoran{% endblock %}
{% block content %}
<section class="status-page">
  <div class="status-card">
    <div class="status-code">{{ code }}</div>
    <h1>{{ title }}</h1>
    <p class="status-message">{{ message }}</p>
    <div class="status-actions">
      <a class="btn btn-primary" href="{{ url_for('dashboard') if current_user else url_for('login') }}">
        {{ 'Kembali ke Dashboard' if current_user else 'Ke Halaman Login' }}
      </a>
    </div>
  </div>
</section>
{% endblock %}
"""

# ------------------------------------------------------------------------------
# Logging keamanan ke stdout (terlihat di docker logs)
# ------------------------------------------------------------------------------

security_logger = logging.getLogger("resto_inventory.security")
if not security_logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(
        logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
    )
    security_logger.addHandler(_handler)
security_logger.setLevel(logging.INFO)
security_logger.propagate = False


# ------------------------------------------------------------------------------
# Utilitas umum & validasi
# ------------------------------------------------------------------------------


def now_wib() -> str:
    """Mengembalikan timestamp saat ini dalam format rapi WIB."""
    return datetime.now(WIB).strftime("%Y-%m-%d %H:%M:%S WIB")


def sanitize_log_text(value: Any, max_len: int = 300) -> str:
    """Menghapus karakter newline untuk mencegah log injection dan membatasi panjang."""
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


def get_client_ip() -> str:
    """Mengambil alamat IP klien langsung dari koneksi WSGI."""
    return sanitize_log_text(request.remote_addr or "unknown", max_len=64)


def escape_like(term: str) -> str:
    """Meng-escape karakter wildcard SQLite LIKE agar pencarian bersifat literal."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def format_qty(value: Any) -> str:
    """Memformat angka stok tanpa akhiran .0 yang tidak perlu."""
    try:
        num = float(value)
    except (TypeError, ValueError):
        return str(value)
    if num.is_integer():
        return str(int(num))
    return f"{num:.2f}".rstrip("0").rstrip(".")


def is_safe_next_url(target: str | None) -> bool:
    """Memvalidasi parameter redirect agar hanya mengarah ke path relatif internal."""
    if not target:
        return False
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return False
    parsed = urlsplit(target)
    return not parsed.scheme and not parsed.netloc


def parse_number(raw: str, field_label: str, *, allow_zero: bool) -> tuple[float | None, str | None]:
    """Mem-parsing angka desimal dari form dan memvalidasi batas nilainya."""
    cleaned = (raw or "").strip().replace(",", ".")
    if not cleaned:
        return None, f"{field_label} wajib diisi."
    try:
        value = float(cleaned)
    except ValueError:
        return None, f"{field_label} harus berupa angka yang valid."
    if not math.isfinite(value):
        return None, f"{field_label} tidak valid."
    if allow_zero and value < 0:
        return None, f"{field_label} tidak boleh bernilai negatif."
    if not allow_zero and value <= 0:
        return None, f"{field_label} harus lebih besar dari 0."
    if value > 1_000_000:
        return None, f"{field_label} melebihi batas maksimum yang diizinkan."
    return round(value, 4), None


def load_required_env() -> dict[str, str]:
    """Membaca environment variable wajib tanpa nilai default/fallback hard-code."""
    values: dict[str, str] = {}
    missing: list[str] = []

    for var_name in REQUIRED_ENV_VARS:
        raw_val = os.environ.get(var_name)
        if raw_val is None or not raw_val.strip():
            missing.append(var_name)
        else:
            values[var_name] = raw_val.strip()

    if missing:
        error_msg = (
            "[CONFIGURATION ERROR] Environment variable wajib belum diset atau kosong: "
            + ", ".join(missing)
            + ". Salin .env.example menjadi .env lalu isi seluruh nilainya sebelum "
            "menjalankan aplikasi."
        )
        security_logger.critical(error_msg)
        raise SystemExit(error_msg)

    if values["ADMIN_USERNAME"].lower() == values["STAFF_USERNAME"].lower():
        error_msg = (
            "[CONFIGURATION ERROR] ADMIN_USERNAME dan STAFF_USERNAME tidak boleh sama."
        )
        security_logger.critical(error_msg)
        raise SystemExit(error_msg)

    if len(values["FLASK_SECRET_KEY"]) < 32:
        security_logger.warning(
            "SECURITY_WARNING | FLASK_SECRET_KEY kurang dari 32 karakter. "
            "Gunakan nilai acak panjang untuk keamanan optimal."
        )

    placeholder_vars = [
        name for name, val in values.items() if val.lower().startswith("ganti_dengan_")
    ]
    if placeholder_vars:
        security_logger.warning(
            "SECURITY_WARNING | Variabel berikut masih menggunakan nilai placeholder: %s",
            ", ".join(placeholder_vars),
        )

    return values


# ------------------------------------------------------------------------------
# Akses database SQLite (aman untuk multi-worker Gunicorn)
# ------------------------------------------------------------------------------


def connect_sqlite(db_path: str) -> sqlite3.Connection:
    """Membuka koneksi SQLite dengan foreign key aktif dan timeout aman."""
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 15000;")
    return conn


def _create_schema(conn: sqlite3.Connection) -> None:
    """Membuat tabel database jika belum tersedia."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('ADMIN', 'USER')),
            created_at TEXT NOT NULL
        );
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ingredients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            category TEXT NOT NULL CHECK (category IN ('Daging', 'Sayur', 'Bumbu', 'Minuman', 'Lainnya')),
            quantity REAL NOT NULL DEFAULT 0 CHECK (quantity >= 0),
            unit TEXT NOT NULL,
            min_stock REAL NOT NULL DEFAULT 0 CHECK (min_stock >= 0),
            supplier TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            updated_by TEXT NOT NULL DEFAULT ''
        );
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS stock_transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ingredient_id INTEGER,
            ingredient_name TEXT NOT NULL,
            tx_type TEXT NOT NULL CHECK (tx_type IN ('IN', 'OUT')),
            quantity REAL NOT NULL CHECK (quantity > 0),
            stock_before REAL NOT NULL,
            stock_after REAL NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            performed_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (ingredient_id) REFERENCES ingredients(id) ON DELETE SET NULL
        );
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL,
            ip_address TEXT NOT NULL
        );
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_ingredients_category ON ingredients(category);"
    )


def init_db(db_path: str, env_values: dict[str, str]) -> None:
    """Menginisialisasi skema SQLite, akun awal, dan data sampel bahan baku."""
    db_dir = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(db_dir, exist_ok=True)

    admin_username = env_values["ADMIN_USERNAME"]
    admin_hash = generate_password_hash(env_values["ADMIN_PASSWORD"])
    staff_username = env_values["STAFF_USERNAME"]
    staff_hash = generate_password_hash(env_values["STAFF_PASSWORD"])

    last_error: sqlite3.OperationalError | None = None
    for attempt in range(1, 11):
        conn: sqlite3.Connection | None = None
        try:
            conn = connect_sqlite(db_path)
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("BEGIN IMMEDIATE;")
            _create_schema(conn)

            user_count = conn.execute("SELECT COUNT(*) FROM users;").fetchone()[0]
            if user_count == 0:
                ts = now_wib()
                conn.execute(
                    """
                    INSERT INTO users (username, password_hash, full_name, role, created_at)
                    VALUES (?, ?, ?, ?, ?);
                    """,
                    (admin_username, admin_hash, "Administrator Restoran", "ADMIN", ts),
                )
                conn.execute(
                    """
                    INSERT INTO users (username, password_hash, full_name, role, created_at)
                    VALUES (?, ?, ?, ?, ?);
                    """,
                    (staff_username, staff_hash, "Staf Operasional", "USER", ts),
                )

                sample_ingredients = [
                    ("Dada Ayam Fillet", "Daging", 18.5, "kg", 10.0, "PT Segar Poultry Nusantara"),
                    ("Daging Sapi Sirloin", "Daging", 3.5, "kg", 5.0, "CV Mitra Daging Prima"),
                    ("Cabai Rawit Merah", "Sayur", 1.5, "kg", 2.0, "Pasar Induk Kramat Jati"),
                    ("Bawang Putih Kupas", "Bumbu", 8.0, "kg", 3.0, "UD Rempah Sejahtera"),
                    ("Sirup Markisa", "Minuman", 12.0, "botol", 6.0, "PT Minuman Tropis Jaya"),
                    ("Minyak Goreng Sawit", "Lainnya", 20.0, "liter", 10.0, "PT Pangan Nusantara"),
                ]

                ingredient_ids: dict[str, int] = {}
                for name, category, qty, unit, min_stock, supplier in sample_ingredients:
                    cursor = conn.execute(
                        """
                        INSERT INTO ingredients
                            (name, category, quantity, unit, min_stock, supplier, updated_at, updated_by)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (name, category, qty, unit, min_stock, supplier, ts, admin_username),
                    )
                    ingredient_ids[name] = int(cursor.lastrowid)

                sample_transactions = [
                    (
                        ingredient_ids["Dada Ayam Fillet"],
                        "Dada Ayam Fillet",
                        "IN",
                        10.0,
                        8.5,
                        18.5,
                        "Restock mingguan dari supplier utama",
                    ),
                    (
                        ingredient_ids["Daging Sapi Sirloin"],
                        "Daging Sapi Sirloin",
                        "OUT",
                        2.5,
                        6.0,
                        3.5,
                        "Pemakaian layanan makan malam dapur utama",
                    ),
                ]
                for ing_id, ing_name, tx_type, qty, before, after, notes in sample_transactions:
                    conn.execute(
                        """
                        INSERT INTO stock_transactions
                            (ingredient_id, ingredient_name, tx_type, quantity,
                             stock_before, stock_after, notes, performed_by, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (ing_id, ing_name, tx_type, qty, before, after, notes, admin_username, ts),
                    )

                init_detail = (
                    "Database baru diinisialisasi dengan 2 akun awal (ADMIN & USER) "
                    "dan 6 data sampel bahan baku restoran."
                )
                conn.execute(
                    """
                    INSERT INTO audit_logs (timestamp, username, role, action, detail, ip_address)
                    VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (ts, "system", "SYSTEM", "INIT_DB", init_detail, "localhost"),
                )
                security_logger.info(
                    "action=INIT_DB user=system role=SYSTEM ip=localhost detail=%s",
                    init_detail,
                )

            conn.commit()
            return
        except sqlite3.OperationalError as exc:
            if conn is not None:
                conn.rollback()
            if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                last_error = exc
                time.sleep(0.1 * attempt + random.uniform(0.02, 0.12))
                continue
            raise
        finally:
            if conn is not None:
                conn.close()

    raise RuntimeError(
        f"Gagal menginisialisasi database SQLite karena terkunci: {last_error}"
    )


# ------------------------------------------------------------------------------
# Factory aplikasi Flask
# ------------------------------------------------------------------------------


def create_app() -> Flask:
    """Membuat dan mengonfigurasi instance aplikasi Flask."""
    load_dotenv()
    env_values = load_required_env()

    db_path = os.environ.get("DATABASE_PATH", "").strip() or os.path.join("data", "inventory.db")
    cookie_secure = os.environ.get("SESSION_COOKIE_SECURE", "").strip().lower() == "true"

    # Inisialisasi database sebelum membersihkan referensi password plaintext di memori
    init_db(db_path, env_values)

    flask_secret_key = env_values["FLASK_SECRET_KEY"]
    env_values.clear()

    # Hash acak sekali pakai untuk menyamakan waktu respons ketika username tidak ditemukan
    dummy_password_hash = generate_password_hash(secrets.token_urlsafe(24))

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=flask_secret_key,
        DATABASE_PATH=db_path,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=cookie_secure,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,
    )

    app.jinja_env.filters["fmt_qty"] = format_qty

    def get_db() -> sqlite3.Connection:
        if "db" not in g:
            g.db = connect_sqlite(app.config["DATABASE_PATH"])
        return g.db

    @app.teardown_appcontext
    def close_db(_exc: BaseException | None) -> None:
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    def write_audit_log(
        action: str,
        detail: str,
        *,
        username: str | None = None,
        role: str | None = None,
        level: int = logging.INFO,
    ) -> None:
        """Mencatat event keamanan ke tabel audit_logs dan stdout logger."""
        user_obj = getattr(g, "current_user", None)
        resolved_user = sanitize_log_text(
            username if username is not None else (user_obj["username"] if user_obj else "anonymous"),
            max_len=64,
        )
        resolved_role = sanitize_log_text(
            role if role is not None else (user_obj["role"] if user_obj else "NONE"),
            max_len=16,
        )
        safe_action = sanitize_log_text(action, max_len=32)
        safe_detail = sanitize_log_text(detail, max_len=350)
        ip_addr = get_client_ip()
        ts = now_wib()

        security_logger.log(
            level,
            "action=%s user=%s role=%s ip=%s detail=%s",
            safe_action,
            resolved_user,
            resolved_role,
            ip_addr,
            safe_detail,
        )

        try:
            conn = get_db()
            conn.execute(
                """
                INSERT INTO audit_logs (timestamp, username, role, action, detail, ip_address)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (ts, resolved_user, resolved_role, safe_action, safe_detail, ip_addr),
            )
            conn.commit()
        except sqlite3.Error as exc:
            security_logger.error(
                "action=AUDIT_DB_ERROR user=%s role=%s ip=%s detail=%s",
                resolved_user,
                resolved_role,
                ip_addr,
                sanitize_log_text(exc),
            )

    def get_csrf_token() -> str:
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_hex(32)
            session["_csrf_token"] = token
        return token

    def validate_csrf() -> bool:
        expected = session.get("_csrf_token", "")
        provided = request.form.get("csrf_token", "")
        if not expected or not provided:
            return False
        return hmac.compare_digest(expected, provided)

    def render_403(message: str | None = None, requested_path: str | None = None) -> tuple[str, int]:
        return (
            render_template(
                "403.html",
                message=message,
                requested_path=requested_path or request.path,
            ),
            403,
        )

    def require_valid_csrf() -> tuple[str, int] | None:
        if not validate_csrf():
            write_audit_log(
                "ACCESS_DENIED",
                f"Token CSRF tidak valid atau tidak ditemukan pada {request.method} {request.path}.",
                level=logging.WARNING,
            )
            return render_403(
                message="Permintaan ditolak karena token keamanan formulir (CSRF) tidak valid atau telah kedaluwarsa. Muat ulang halaman lalu coba kembali.",
                requested_path=request.path,
            )
        return None

    # ------------------------------------------------------------------
    # Decorator autentikasi & otorisasi RBAC
    # ------------------------------------------------------------------

    def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            user_id = session.get("user_id")
            if not user_id:
                session.clear()
                return redirect(url_for("login", next=request.path))

            # Verifikasi ulang user di database (Zero Trust: selalu verifikasi)
            row = get_db().execute(
                "SELECT id, username, full_name, role FROM users WHERE id = ?;",
                (user_id,),
            ).fetchone()
            if row is None:
                session.clear()
                flash("Sesi Anda sudah tidak berlaku. Silakan login kembali.", "error")
                return redirect(url_for("login"))

            g.current_user = dict(row)
            return view(*args, **kwargs)

        return wrapped

    def role_required(*allowed_roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(view: Callable[..., Any]) -> Callable[..., Any]:
            @wraps(view)
            def wrapped(*args: Any, **kwargs: Any) -> Any:
                user = getattr(g, "current_user", None)
                if user is None:
                    return redirect(url_for("login", next=request.path))

                if user["role"] not in allowed_roles:
                    required_label = ", ".join(allowed_roles)
                    write_audit_log(
                        "ACCESS_DENIED",
                        f"Akses ditolak ke {request.method} {request.path} untuk role {user['role']} "
                        f"(memerlukan role: {required_label}).",
                        level=logging.WARNING,
                    )
                    return render_403(requested_path=request.path)

                return view(*args, **kwargs)

            return wrapped

        return decorator

    # ------------------------------------------------------------------
    # Security headers & context processor
    # ------------------------------------------------------------------

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "current_user": getattr(g, "current_user", None),
            "csrf_token": get_csrf_token,
            "categories": CATEGORIES,
            "suggested_units": SUGGESTED_UNITS,
        }

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'"
        )
        if app.config["SESSION_COOKIE_SECURE"]:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    # ------------------------------------------------------------------
    # Error handlers
    # ------------------------------------------------------------------

    @app.errorhandler(403)
    def handle_403(_exc: Any) -> tuple[str, int]:
        return render_403(requested_path=request.path)

    @app.errorhandler(404)
    def handle_404(_exc: Any) -> tuple[str, int]:
        return (
            render_template_string(
                GENERIC_ERROR_TEMPLATE,
                code=404,
                title="Halaman Tidak Ditemukan",
                message="Halaman atau data yang Anda cari tidak tersedia di sistem.",
            ),
            404,
        )

    @app.errorhandler(405)
    def handle_405(_exc: Any) -> tuple[str, int]:
        return (
            render_template_string(
                GENERIC_ERROR_TEMPLATE,
                code=405,
                title="Metode Tidak Diizinkan",
                message="Metode HTTP yang digunakan tidak didukung untuk alamat ini.",
            ),
            405,
        )

    @app.errorhandler(500)
    def handle_500(_exc: Any) -> tuple[str, int]:
        return (
            render_template_string(
                GENERIC_ERROR_TEMPLATE,
                code=500,
                title="Terjadi Kesalahan Server",
                message="Permintaan tidak dapat diproses saat ini. Silakan coba beberapa saat lagi.",
            ),
            500,
        )

    # ------------------------------------------------------------------
    # Route autentikasi
    # ------------------------------------------------------------------

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Any:
        if session.get("user_id"):
            return redirect(url_for("dashboard"))

        error_message: str | None = None
        entered_username = ""

        if request.method == "POST":
            entered_username = request.form.get("username", "").strip()
            entered_password = request.form.get("password", "")

            if not entered_username or not entered_password:
                error_message = "Username dan password wajib diisi."
                write_audit_log(
                    "LOGIN_FAILED",
                    "Percobaan login dengan username atau password kosong.",
                    username=entered_username or "kosong",
                    role="NONE",
                    level=logging.WARNING,
                )
                return render_template(
                    "login.html",
                    error=error_message,
                    username=entered_username,
                ), 401

            user = get_db().execute(
                "SELECT id, username, password_hash, full_name, role FROM users WHERE username = ?;",
                (entered_username,),
            ).fetchone()

            if user is not None:
                password_ok = check_password_hash(user["password_hash"], entered_password)
            else:
                check_password_hash(dummy_password_hash, entered_password)
                password_ok = False

            if user is None or not password_ok:
                error_message = "Username atau password salah. Silakan periksa kembali kredensial Anda."
                write_audit_log(
                    "LOGIN_FAILED",
                    f"Gagal autentikasi untuk username '{sanitize_log_text(entered_username, 64)}'.",
                    username=entered_username,
                    role=user["role"] if user else "UNKNOWN",
                    level=logging.WARNING,
                )
                return render_template(
                    "login.html",
                    error=error_message,
                    username=entered_username,
                ), 401

            # Cegah session fixation dengan membersihkan sesi lama terlebih dahulu
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["role"] = user["role"]
            session["_csrf_token"] = secrets.token_hex(32)
            session.permanent = True

            write_audit_log(
                "LOGIN_SUCCESS",
                f"Pengguna '{user['username']}' berhasil login dengan role {user['role']}.",
                username=user["username"],
                role=user["role"],
                level=logging.INFO,
            )

            next_url = request.args.get("next") or request.form.get("next")
            if is_safe_next_url(next_url):
                return redirect(next_url)
            return redirect(url_for("dashboard"))

        return render_template("login.html", error=error_message, username=entered_username)

    @app.route("/logout", methods=["GET", "POST"])
    def logout() -> Any:
        if request.method == "GET":
            return redirect(url_for("dashboard") if session.get("user_id") else url_for("login"))

        if session.get("user_id"):
            csrf_error = require_valid_csrf()
            if csrf_error is not None:
                return csrf_error

            write_audit_log(
                "LOGOUT",
                f"Pengguna '{session.get('username', 'unknown')}' keluar dari sistem.",
                username=session.get("username", "unknown"),
                role=session.get("role", "NONE"),
                level=logging.INFO,
            )

        session.clear()
        flash("Anda telah berhasil keluar dari sistem.", "success")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------
    # Dashboard utama (semua user terautentikasi)
    # ------------------------------------------------------------------

    @app.route("/", methods=["GET"])
    @login_required
    def dashboard() -> str:
        conn = get_db()

        search_q = request.args.get("q", "").strip()[:100]
        selected_category = request.args.get("category", "").strip()
        selected_status = request.args.get("status", "").strip().lower()

        if selected_category not in CATEGORIES:
            selected_category = ""
        if selected_status not in ("low", "safe"):
            selected_status = ""

        clauses: list[str] = []
        params: list[Any] = []

        if search_q:
            like_pattern = f"%{escape_like(search_q)}%"
            clauses.append("(name LIKE ? ESCAPE '\\' OR supplier LIKE ? ESCAPE '\\')")
            params.extend([like_pattern, like_pattern])

        if selected_category:
            clauses.append("category = ?")
            params.append(selected_category)

        if selected_status == "low":
            clauses.append("quantity <= min_stock")
        elif selected_status == "safe":
            clauses.append("quantity > min_stock")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        items = conn.execute(
            f"""
            SELECT id, name, category, quantity, unit, min_stock, supplier, updated_at, updated_by
            FROM ingredients
            {where_sql}
            ORDER BY
                CASE WHEN quantity <= min_stock THEN 0 ELSE 1 END,
                name COLLATE NOCASE ASC;
            """,
            params,
        ).fetchall()

        total_items = conn.execute("SELECT COUNT(*) FROM ingredients;").fetchone()[0]
        low_stock_count = conn.execute(
            "SELECT COUNT(*) FROM ingredients WHERE quantity <= min_stock;"
        ).fetchone()[0]
        total_transactions = conn.execute(
            "SELECT COUNT(*) FROM stock_transactions;"
        ).fetchone()[0]

        has_filter = bool(search_q or selected_category or selected_status)

        return render_template(
            "dashboard.html",
            items=items,
            total_items=total_items,
            low_stock_count=low_stock_count,
            total_transactions=total_transactions,
            search_q=search_q,
            selected_category=selected_category,
            selected_status=selected_status,
            has_filter=has_filter,
        )

    # ------------------------------------------------------------------
    # CRUD bahan baku (khusus ADMIN)
    # ------------------------------------------------------------------

    def validate_ingredient_form(form: Any) -> tuple[dict[str, Any], list[str]]:
        errors: list[str] = []

        name = form.get("name", "").strip()
        category = form.get("category", "").strip()
        unit = form.get("unit", "").strip()
        supplier = form.get("supplier", "").strip()
        raw_qty = form.get("quantity", "")
        raw_min = form.get("min_stock", "")

        if not name:
            errors.append("Nama bahan baku wajib diisi.")
        elif len(name) > 100:
            errors.append("Nama bahan baku maksimal 100 karakter.")

        if category not in CATEGORIES:
            errors.append("Kategori bahan tidak valid.")

        if not unit:
            errors.append("Satuan bahan wajib diisi (misal: kg, liter, botol).")
        elif len(unit) > 30:
            errors.append("Satuan maksimal 30 karakter.")

        if len(supplier) > 120:
            errors.append("Nama supplier maksimal 120 karakter.")

        quantity, qty_err = parse_number(raw_qty, "Stok saat ini", allow_zero=True)
        if qty_err:
            errors.append(qty_err)

        min_stock, min_err = parse_number(raw_min, "Stok minimum", allow_zero=True)
        if min_err:
            errors.append(min_err)

        data = {
            "name": name,
            "category": category,
            "quantity": quantity if quantity is not None else raw_qty,
            "unit": unit,
            "min_stock": min_stock if min_stock is not None else raw_min,
            "supplier": supplier,
        }
        return data, errors

    @app.route("/items/add", methods=["GET", "POST"])
    @login_required
    @role_required("ADMIN")
    def add_item() -> Any:
        form_data: dict[str, Any] = {
            "name": "",
            "category": "Daging",
            "quantity": "0",
            "unit": "kg",
            "min_stock": "0",
            "supplier": "",
        }
        errors: list[str] = []

        if request.method == "POST":
            csrf_error = require_valid_csrf()
            if csrf_error is not None:
                return csrf_error

            form_data, errors = validate_ingredient_form(request.form)
            if not errors:
                conn = get_db()
                ts = now_wib()
                actor = g.current_user["username"]
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                    cursor = conn.execute(
                        """
                        INSERT INTO ingredients
                            (name, category, quantity, unit, min_stock, supplier, updated_at, updated_by)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            form_data["name"],
                            form_data["category"],
                            form_data["quantity"],
                            form_data["unit"],
                            form_data["min_stock"],
                            form_data["supplier"],
                            ts,
                            actor,
                        ),
                    )
                    new_id = int(cursor.lastrowid)

                    if form_data["quantity"] > 0:
                        conn.execute(
                            """
                            INSERT INTO stock_transactions
                                (ingredient_id, ingredient_name, tx_type, quantity,
                                 stock_before, stock_after, notes, performed_by, created_at)
                            VALUES (?, ?, 'IN', ?, 0, ?, ?, ?, ?);
                            """,
                            (
                                new_id,
                                form_data["name"],
                                form_data["quantity"],
                                form_data["quantity"],
                                "Stok awal saat penambahan bahan baku",
                                actor,
                                ts,
                            ),
                        )

                    conn.commit()
                except sqlite3.IntegrityError:
                    conn.rollback()
                    errors.append(
                        f"Bahan baku dengan nama '{form_data['name']}' sudah terdaftar."
                    )
                else:
                    write_audit_log(
                        "CREATE_ITEM",
                        f"Menambahkan bahan '{form_data['name']}' (ID={new_id}, "
                        f"kategori={form_data['category']}, stok={format_qty(form_data['quantity'])} "
                        f"{form_data['unit']}, min={format_qty(form_data['min_stock'])}).",
                    )
                    flash(
                        f"Bahan baku '{form_data['name']}' berhasil ditambahkan.",
                        "success",
                    )
                    return redirect(url_for("dashboard"))

        return render_template(
            "item_form.html",
            mode="add",
            item_id=None,
            form_data=form_data,
            errors=errors,
        )

    @app.route("/items/<int:item_id>/edit", methods=["GET", "POST"])
    @login_required
    @role_required("ADMIN")
    def edit_item(item_id: int) -> Any:
        conn = get_db()
        existing = conn.execute(
            """
            SELECT id, name, category, quantity, unit, min_stock, supplier
            FROM ingredients
            WHERE id = ?;
            """,
            (item_id,),
        ).fetchone()
        if existing is None:
            abort(404)

        form_data: dict[str, Any] = {
            "name": existing["name"],
            "category": existing["category"],
            "quantity": format_qty(existing["quantity"]),
            "unit": existing["unit"],
            "min_stock": format_qty(existing["min_stock"]),
            "supplier": existing["supplier"],
        }
        errors: list[str] = []

        if request.method == "POST":
            csrf_error = require_valid_csrf()
            if csrf_error is not None:
                return csrf_error

            form_data, errors = validate_ingredient_form(request.form)
            if not errors:
                ts = now_wib()
                actor = g.current_user["username"]
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                    conn.execute(
                        """
                        UPDATE ingredients
                        SET name = ?, category = ?, quantity = ?, unit = ?,
                            min_stock = ?, supplier = ?, updated_at = ?, updated_by = ?
                        WHERE id = ?;
                        """,
                        (
                            form_data["name"],
                            form_data["category"],
                            form_data["quantity"],
                            form_data["unit"],
                            form_data["min_stock"],
                            form_data["supplier"],
                            ts,
                            actor,
                            item_id,
                        ),
                    )
                    conn.commit()
                except sqlite3.IntegrityError:
                    conn.rollback()
                    errors.append(
                        f"Nama bahan baku '{form_data['name']}' sudah digunakan oleh item lain."
                    )
                else:
                    write_audit_log(
                        "UPDATE_ITEM",
                        f"Memperbarui bahan ID={item_id}: '{existing['name']}' -> '{form_data['name']}', "
                        f"stok {format_qty(existing['quantity'])} -> {format_qty(form_data['quantity'])} "
                        f"{form_data['unit']}, min {format_qty(existing['min_stock'])} -> "
                        f"{format_qty(form_data['min_stock'])}.",
                    )
                    flash(
                        f"Perubahan pada '{form_data['name']}' berhasil disimpan.",
                        "success",
                    )
                    return redirect(url_for("dashboard"))

        return render_template(
            "item_form.html",
            mode="edit",
            item_id=item_id,
            form_data=form_data,
            errors=errors,
        )

    @app.route("/items/<int:item_id>/delete", methods=["GET", "POST"])
    @login_required
    @role_required("ADMIN")
    def delete_item(item_id: int) -> Any:
        if request.method == "GET":
            flash("Penghapusan bahan baku hanya dapat dilakukan melalui tombol Hapus.", "info")
            return redirect(url_for("dashboard"))

        csrf_error = require_valid_csrf()
        if csrf_error is not None:
            return csrf_error

        conn = get_db()
        conn.execute("BEGIN IMMEDIATE;")
        item = conn.execute(
            "SELECT id, name, category, quantity, unit FROM ingredients WHERE id = ?;",
            (item_id,),
        ).fetchone()
        if item is None:
            conn.rollback()
            flash("Bahan baku tidak ditemukan atau sudah dihapus sebelumnya.", "error")
            return redirect(url_for("dashboard"))

        conn.execute("DELETE FROM ingredients WHERE id = ?;", (item_id,))
        conn.commit()

        write_audit_log(
            "DELETE_ITEM",
            f"Menghapus bahan '{item['name']}' (ID={item['id']}, kategori={item['category']}, "
            f"stok terakhir={format_qty(item['quantity'])} {item['unit']}).",
            level=logging.WARNING,
        )
        flash(
            f"Bahan baku '{item['name']}' berhasil dihapus. Riwayat transaksi terkait tetap tersimpan.",
            "success",
        )
        return redirect(url_for("dashboard"))

    # ------------------------------------------------------------------
    # Transaksi stok masuk & keluar
    # ------------------------------------------------------------------

    def render_transactions_page(
        *,
        form_errors: list[str] | None = None,
        form_data: dict[str, str] | None = None,
        status_code: int = 200,
    ) -> tuple[str, int]:
        conn = get_db()
        tx_filter = request.args.get("type", "").strip().upper()
        if tx_filter not in ("IN", "OUT"):
            tx_filter = ""
        search_q = request.args.get("q", "").strip()[:100]

        clauses: list[str] = []
        params: list[Any] = []
        if tx_filter:
            clauses.append("tx_type = ?")
            params.append(tx_filter)
        if search_q:
            like_pattern = f"%{escape_like(search_q)}%"
            clauses.append("(ingredient_name LIKE ? ESCAPE '\\' OR notes LIKE ? ESCAPE '\\')")
            params.extend([like_pattern, like_pattern])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        transactions = conn.execute(
            f"""
            SELECT id, ingredient_id, ingredient_name, tx_type, quantity,
                   stock_before, stock_after, notes, performed_by, created_at
            FROM stock_transactions
            {where_sql}
            ORDER BY id DESC
            LIMIT 200;
            """,
            params,
        ).fetchall()

        ingredients = conn.execute(
            """
            SELECT id, name, quantity, unit, category
            FROM ingredients
            ORDER BY name COLLATE NOCASE ASC;
            """
        ).fetchall()

        total_tx = conn.execute("SELECT COUNT(*) FROM stock_transactions;").fetchone()[0]
        total_in = conn.execute(
            "SELECT COUNT(*) FROM stock_transactions WHERE tx_type = 'IN';"
        ).fetchone()[0]
        total_out = conn.execute(
            "SELECT COUNT(*) FROM stock_transactions WHERE tx_type = 'OUT';"
        ).fetchone()[0]

        return (
            render_template(
                "transactions.html",
                transactions=transactions,
                ingredients=ingredients,
                tx_types=TX_TYPES,
                tx_filter=tx_filter,
                search_q=search_q,
                total_tx=total_tx,
                total_in=total_in,
                total_out=total_out,
                form_errors=form_errors or [],
                form_data=form_data or {"ingredient_id": "", "tx_type": "IN", "quantity": "", "notes": ""},
            ),
            status_code,
        )

    @app.route("/transactions", methods=["GET"])
    @login_required
    def transactions_list() -> tuple[str, int]:
        return render_transactions_page()

    @app.route("/transactions", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def transactions_create() -> Any:
        csrf_error = require_valid_csrf()
        if csrf_error is not None:
            return csrf_error

        raw_ing_id = request.form.get("ingredient_id", "").strip()
        tx_type = request.form.get("tx_type", "").strip().upper()
        raw_qty = request.form.get("quantity", "")
        notes = request.form.get("notes", "").strip()

        form_data = {
            "ingredient_id": raw_ing_id,
            "tx_type": tx_type if tx_type in TX_TYPES else "IN",
            "quantity": raw_qty.strip(),
            "notes": notes,
        }
        errors: list[str] = []

        ingredient_id: int | None = None
        if not raw_ing_id:
            errors.append("Pilih bahan baku terlebih dahulu.")
        else:
            try:
                ingredient_id = int(raw_ing_id)
            except ValueError:
                errors.append("Pilihan bahan baku tidak valid.")

        if tx_type not in TX_TYPES:
            errors.append("Jenis transaksi harus Stok Masuk (IN) atau Stok Keluar (OUT).")

        qty, qty_err = parse_number(raw_qty, "Jumlah transaksi", allow_zero=False)
        if qty_err:
            errors.append(qty_err)

        if len(notes) > 250:
            errors.append("Keterangan maksimal 250 karakter.")

        if errors:
            return render_transactions_page(form_errors=errors, form_data=form_data, status_code=400)

        conn = get_db()
        ts = now_wib()
        actor = g.current_user["username"]

        try:
            conn.execute("BEGIN IMMEDIATE;")
            item = conn.execute(
                "SELECT id, name, quantity, unit FROM ingredients WHERE id = ?;",
                (ingredient_id,),
            ).fetchone()
            if item is None:
                conn.rollback()
                return render_transactions_page(
                    form_errors=["Bahan baku yang dipilih tidak ditemukan."],
                    form_data=form_data,
                    status_code=404,
                )

            stock_before = float(item["quantity"])
            if tx_type == "OUT" and qty > stock_before:
                conn.rollback()
                return render_transactions_page(
                    form_errors=[
                        f"Stok '{item['name']}' tidak mencukupi untuk pemakaian "
                        f"{format_qty(qty)} {item['unit']} (tersedia: "
                        f"{format_qty(stock_before)} {item['unit']})."
                    ],
                    form_data=form_data,
                    status_code=400,
                )

            if tx_type == "IN":
                stock_after = round(stock_before + qty, 4)
            else:
                stock_after = round(stock_before - qty, 4)

            conn.execute(
                """
                UPDATE ingredients
                SET quantity = ?, updated_at = ?, updated_by = ?
                WHERE id = ?;
                """,
                (stock_after, ts, actor, item["id"]),
            )
            conn.execute(
                """
                INSERT INTO stock_transactions
                    (ingredient_id, ingredient_name, tx_type, quantity,
                     stock_before, stock_after, notes, performed_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    item["id"],
                    item["name"],
                    tx_type,
                    qty,
                    stock_before,
                    stock_after,
                    notes,
                    actor,
                    ts,
                ),
            )
            conn.commit()
        except sqlite3.Error:
            conn.rollback()
            raise

        tx_label = "MASUK" if tx_type == "IN" else "KELUAR"
        write_audit_log(
            "STOCK_TX",
            f"Transaksi {tx_label} bahan '{item['name']}': {format_qty(qty)} {item['unit']} "
            f"(stok {format_qty(stock_before)} -> {format_qty(stock_after)}). "
            f"Catatan: {notes or '-'}",
        )
        flash(
            f"Transaksi stok {tx_label.lower()} untuk '{item['name']}' berhasil dicatat. "
            f"Stok terbaru: {format_qty(stock_after)} {item['unit']}.",
            "success",
        )
        return redirect(url_for("transactions_list"))

    # ------------------------------------------------------------------
    # Panel Admin & Security Audit Logs (khusus ADMIN)
    # ------------------------------------------------------------------

    @app.route("/admin", methods=["GET"])
    @login_required
    @role_required("ADMIN")
    def admin_panel() -> str:
        conn = get_db()
        action_filter = request.args.get("action", "").strip().upper()
        if action_filter not in AUDIT_ACTIONS:
            action_filter = ""

        # Sengaja tidak mengambil kolom password_hash agar tidak pernah terekspos ke template
        users = conn.execute(
            """
            SELECT id, username, full_name, role, created_at
            FROM users
            ORDER BY CASE WHEN role = 'ADMIN' THEN 0 ELSE 1 END, id ASC;
            """
        ).fetchall()

        if action_filter:
            audit_logs = conn.execute(
                """
                SELECT id, timestamp, username, role, action, detail, ip_address
                FROM audit_logs
                WHERE action = ?
                ORDER BY id DESC
                LIMIT 200;
                """,
                (action_filter,),
            ).fetchall()
        else:
            audit_logs = conn.execute(
                """
                SELECT id, timestamp, username, role, action, detail, ip_address
                FROM audit_logs
                ORDER BY id DESC
                LIMIT 200;
                """
            ).fetchall()

        total_logs = conn.execute("SELECT COUNT(*) FROM audit_logs;").fetchone()[0]
        failed_logins = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE action = 'LOGIN_FAILED';"
        ).fetchone()[0]
        denied_count = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE action = 'ACCESS_DENIED';"
        ).fetchone()[0]

        return render_template(
            "admin.html",
            users=users,
            audit_logs=audit_logs,
            audit_actions=AUDIT_ACTIONS,
            action_filter=action_filter,
            total_users=len(users),
            total_logs=total_logs,
            failed_logins=failed_logins,
            denied_count=denied_count,
        )

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
