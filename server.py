from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import partial
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit
import uuid

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "store.sqlite3"
UPLOAD_DIR = ROOT / "uploads"
WHATSAPP_NUMBER = os.environ.get("WHATSAPP_NUMBER", "+9647510572447")
PUBLIC_SITE_URL = os.environ.get("PUBLIC_SITE_URL", "").strip().rstrip("/")
HOST = os.environ.get("WATCHSHOP_HOST", "127.0.0.1")
PORT = int(os.environ.get("WATCHSHOP_PORT", "8765"))
MAX_REQUEST = 14 * 1024 * 1024
SESSION_SECONDS = 12 * 60 * 60
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"
SESSIONS: dict[str, float] = {}
LOGIN_ATTEMPTS: dict[str, tuple[int, float]] = {}
VALID_STATUSES = {"received", "confirmed", "shipped", "delivered", "cancelled"}
PRICE_PATTERN = re.compile(r"(\d[\d,]*)\s*iqd", re.IGNORECASE)
IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=15000")
    return con


def name_from_filename(path: Path) -> str:
    stem = PRICE_PATTERN.sub("", path.stem).strip(" '_-")
    stem = re.sub(r"\s+", " ", stem)
    overrides = {
        "ap": "AP", "pp": "PP", "d": "D", "rolex": "Rolex",
        "patek": "Patek", "buggati": "Buggati", "hublot": "Hublot",
        "jacob": "Jacob", "fossil": "Fossil", "richard": "Richard",
        "oqyan": "Oqyan", "choklete": "Choklete", "philipe": "Philipe",
        "philippe": "Philippe", "women": "Women", "woman": "Woman",
        "w": "W", "watch": "Watch", "snake": "Snake", "orange": "Orange",
        "blue": "Blue", "red": "Red", "black": "Black", "gold": "Gold",
    }
    return " ".join(overrides.get(word.lower(), word.capitalize()) for word in stem.split())


def product_from_row(row: sqlite3.Row) -> dict:
    result = dict(row)
    for key in ("featured", "is_bestseller", "is_new", "active"):
        result[key] = bool(result[key])
    return result


def seed_catalog(con: sqlite3.Connection) -> None:
    if con.execute("SELECT COUNT(*) FROM products").fetchone()[0]:
        return
    files = sorted(
        p for p in ROOT.iterdir()
        if p.is_file() and p.suffix.lower() in IMAGE_EXTENSIONS
        and PRICE_PATTERN.search(p.stem)
    )
    for index, path in enumerate(files):
        match = PRICE_PATTERN.search(path.stem)
        if not match:
            continue
        price = int(match.group(1).replace(",", ""))
        title = name_from_filename(path)
        product_id = hashlib.sha256(path.name.encode("utf-8")).hexdigest()[:18]
        gender = "women" if re.search(r"\b(women|woman)\b", title, re.IGNORECASE) else "all"
        con.execute(
            """INSERT INTO products
            (id,title,model,description,price,image,stock,gender,featured,is_bestseller,is_new,active,sales_count,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (product_id, title, "", "", price, path.name, None, gender,
             1 if index < 8 else 0, 0, 0, 1, 0, now_iso()),
        )


def initialize() -> None:
    UPLOAD_DIR.mkdir(exist_ok=True)
    with connect() as con:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS admin (
                id INTEGER PRIMARY KEY CHECK(id=1),
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS products (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                model TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                price INTEGER NOT NULL CHECK(price > 0),
                image TEXT NOT NULL,
                stock INTEGER NULL CHECK(stock IS NULL OR stock >= 0),
                gender TEXT NOT NULL DEFAULT 'all',
                featured INTEGER NOT NULL DEFAULT 0,
                is_bestseller INTEGER NOT NULL DEFAULT 0,
                is_new INTEGER NOT NULL DEFAULT 0,
                active INTEGER NOT NULL DEFAULT 1,
                sales_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_number TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                customer_name TEXT NOT NULL,
                customer_phone TEXT NOT NULL,
                city TEXT NOT NULL,
                address TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                total INTEGER NOT NULL,
                items_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'received',
                payment_method TEXT NOT NULL DEFAULT 'cash_on_delivery'
            );
            CREATE INDEX IF NOT EXISTS products_active_idx ON products(active);
            CREATE INDEX IF NOT EXISTS orders_created_idx ON orders(created_at DESC);
            """
        )
        seed_catalog(con)


def admin_exists() -> bool:
    with connect() as con:
        return con.execute("SELECT 1 FROM admin WHERE id=1").fetchone() is not None


def password_hash(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000).hex()


def clean_text(value, maximum: int) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()[:maximum]


class StoreHandler(SimpleHTTPRequestHandler):
    server_version = "RolexWatchShop/1.0"

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; connect-src 'self'; "
            "base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        )
        super().end_headers()

    def send_json(self, status: int, data: dict, extra_headers: dict | None = None) -> None:
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def read_json(self) -> dict:
        size = int(self.headers.get("Content-Length", "0"))
        if size < 0 or size > MAX_REQUEST:
            raise ValueError("Request is too large.")
        raw = self.rfile.read(size)
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object.")
        return data

    def error(self, status: int, message: str) -> None:
        self.send_json(status, {"error": message})

    def session_token(self) -> str | None:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        morsel = cookie.get("watchshop_session")
        if not morsel:
            return None
        token = morsel.value
        expiry = SESSIONS.get(token)
        if expiry is None or expiry < time.time():
            SESSIONS.pop(token, None)
            return None
        SESSIONS[token] = time.time() + SESSION_SECONDS
        return token

    def require_admin(self) -> bool:
        if self.session_token():
            return True
        self.error(401, "Administrator sign-in required.")
        return False

    def cookie_header(self, token: str, max_age: int = SESSION_SECONDS) -> str:
        secure = "; Secure" if COOKIE_SECURE else ""
        return f"watchshop_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"

    def do_GET(self) -> None:
        route = urlsplit(self.path).path
        if route == "/api/products":
            with connect() as con:
                rows = con.execute("SELECT * FROM products WHERE active=1 ORDER BY featured DESC,title COLLATE NOCASE").fetchall()
            return self.send_json(200, {"products": [product_from_row(r) for r in rows]})
        if route == "/api/config":
            return self.send_json(200, {"whatsapp_number": WHATSAPP_NUMBER, "public_site_url": PUBLIC_SITE_URL})
        if route == "/api/admin/setup":
            return self.send_json(200, {"admin_exists": admin_exists()})
        if route == "/api/admin/session":
            return self.send_json(200, {"authenticated": bool(self.session_token())})
        if route == "/api/admin/products":
            if not self.require_admin():
                return
            with connect() as con:
                rows = con.execute("SELECT * FROM products ORDER BY title COLLATE NOCASE").fetchall()
            return self.send_json(200, {"products": [product_from_row(r) for r in rows]})
        if route == "/api/admin/orders":
            if not self.require_admin():
                return
            with connect() as con:
                rows = con.execute("SELECT * FROM orders ORDER BY created_at DESC").fetchall()
            orders = []
            for row in rows:
                order = dict(row)
                order["items"] = json.loads(order.pop("items_json"))
                orders.append(order)
            return self.send_json(200, {"orders": orders})
        if route.startswith("/api/"):
            return self.error(404, "Not found.")
        decoded = unquote(route)
        parts = Path(decoded.lstrip("/")).parts
        blocked = any(p.startswith(".") for p in parts) or any(
            p.lower() in {"server.py", "store.sqlite3", "store.sqlite3-shm", "store.sqlite3-wal", "readme.md", "work"}
            or p.lower().endswith((".py", ".pyc", ".sqlite", ".sqlite3", ".db"))
            for p in parts
        )
        resolved = (ROOT / Path(*parts)).resolve() if parts else ROOT
        if blocked or (resolved != ROOT and ROOT not in resolved.parents):
            return self.send_error(404, "Not found")
        super().do_GET()

    def do_HEAD(self) -> None:
        route = unquote(urlsplit(self.path).path)
        parts = Path(route.lstrip("/")).parts
        if any(p.startswith(".") for p in parts) or any(p.lower().endswith((".py", ".sqlite", ".sqlite3", ".db")) for p in parts):
            return self.send_error(404, "Not found")
        super().do_HEAD()

    def do_POST(self) -> None:
        route = urlsplit(self.path).path
        try:
            data = self.read_json()
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            return self.error(400, str(exc) or "Invalid request.")

        if route == "/api/admin/setup":
            if self.client_address[0] not in {"127.0.0.1", "::1"}:
                return self.error(403, "Create the first administrator account from the shop computer.")
            if admin_exists():
                return self.error(409, "Administrator account already exists.")
            password = str(data.get("password", ""))
            if len(password) < 12:
                return self.error(400, "Use a password with at least 12 characters.")
            salt = secrets.token_bytes(24)
            digest = password_hash(password, salt)
            try:
                with connect() as con:
                    con.execute(
                        "INSERT INTO admin(id,salt,password_hash,created_at) VALUES(1,?,?,?)",
                        (salt.hex(), digest, now_iso()),
                    )
            except sqlite3.IntegrityError:
                return self.error(409, "Administrator account already exists.")
            return self.create_session()

        if route == "/api/admin/login":
            ip = self.client_address[0]
            attempts, locked_until = LOGIN_ATTEMPTS.get(ip, (0, 0))
            if locked_until > time.time():
                return self.error(429, "Too many attempts. Try again shortly.")
            with connect() as con:
                row = con.execute("SELECT salt,password_hash FROM admin WHERE id=1").fetchone()
            if row is None:
                return self.error(409, "Set up the administrator account first.")
            salt = bytes.fromhex(row["salt"])
            given = password_hash(str(data.get("password", "")), salt)
            if not hmac.compare_digest(given, row["password_hash"]):
                attempts += 1
                LOGIN_ATTEMPTS[ip] = (attempts, time.time() + 300 if attempts >= 5 else 0)
                return self.error(401, "Incorrect password.")
            LOGIN_ATTEMPTS.pop(ip, None)
            return self.create_session()

        if route == "/api/admin/logout":
            token = self.session_token()
            if token:
                SESSIONS.pop(token, None)
            return self.send_json(200, {"ok": True}, {"Set-Cookie": self.cookie_header("", 0)})

        if route == "/api/admin/upload":
            if not self.require_admin():
                return
            try:
                image_path = self.save_upload(str(data.get("image_data", "")), str(data.get("filename", "")))
            except ValueError as exc:
                return self.error(400, str(exc))
            return self.send_json(201, {"image": image_path})

        if route == "/api/admin/products":
            if not self.require_admin():
                return
            try:
                payload = self.validate_product(data)
            except ValueError as exc:
                return self.error(400, str(exc))
            payload["id"] = secrets.token_hex(9)
            payload["created_at"] = now_iso()
            with connect() as con:
                con.execute(
                    """INSERT INTO products
                    (id,title,model,description,price,image,stock,gender,featured,is_bestseller,is_new,active,sales_count,created_at)
                    VALUES(:id,:title,:model,:description,:price,:image,:stock,:gender,:featured,:is_bestseller,:is_new,:active,0,:created_at)""",
                    payload,
                )
                row = con.execute("SELECT * FROM products WHERE id=?", (payload["id"],)).fetchone()
            return self.send_json(201, {"product": product_from_row(row)})

        if route == "/api/orders":
            try:
                return self.create_order(data)
            except ValueError as exc:
                return self.error(400, str(exc))
            except sqlite3.Error:
                return self.error(500, "Could not save the order. Please retry.")

        return self.error(404, "Not found.")

    def do_PUT(self) -> None:
        route = urlsplit(self.path).path
        if not self.require_admin():
            return
        try:
            data = self.read_json()
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            return self.error(400, str(exc) or "Invalid request.")
        if route.startswith("/api/admin/products/"):
            product_id = unquote(route.rsplit("/", 1)[-1])
            try:
                payload = self.validate_product(data)
            except ValueError as exc:
                return self.error(400, str(exc))
            with connect() as con:
                cur = con.execute(
                    """UPDATE products SET title=:title,model=:model,description=:description,price=:price,
                    image=:image,stock=:stock,gender=:gender,featured=:featured,is_bestseller=:is_bestseller,
                    is_new=:is_new,active=:active WHERE id=:id""",
                    {**payload, "id": product_id},
                )
                if not cur.rowcount:
                    return self.error(404, "Watch not found.")
                row = con.execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone()
            return self.send_json(200, {"product": product_from_row(row)})
        if route.startswith("/api/admin/orders/"):
            order_id = route.rsplit("/", 1)[-1]
            status = str(data.get("status", ""))
            if status not in VALID_STATUSES:
                return self.error(400, "Invalid order status.")
            with connect() as con:
                order = con.execute("SELECT status,items_json FROM orders WHERE id=?", (order_id,)).fetchone()
                if order is None:
                    return self.error(404, "Order not found.")
                old_status = order["status"]
                items = json.loads(order["items_json"])
                if old_status == "cancelled" and status != "cancelled":
                    for item in items:
                        product = con.execute("SELECT stock,title FROM products WHERE id=?", (item["product_id"],)).fetchone()
                        if product is not None and product["stock"] is not None and item["quantity"] > product["stock"]:
                            return self.error(409, "Not enough stock to reopen this cancelled order.")
                    for item in items:
                        con.execute(
                            "UPDATE products SET stock=CASE WHEN stock IS NULL THEN NULL ELSE stock-? END,sales_count=sales_count+? WHERE id=?",
                            (item["quantity"], item["quantity"], item["product_id"]),
                        )
                elif old_status != "cancelled" and status == "cancelled":
                    for item in items:
                        con.execute(
                            "UPDATE products SET stock=CASE WHEN stock IS NULL THEN NULL ELSE stock+? END,sales_count=MAX(0,sales_count-?) WHERE id=?",
                            (item["quantity"], item["quantity"], item["product_id"]),
                        )
                con.execute("UPDATE orders SET status=? WHERE id=?", (status, order_id))
            return self.send_json(200, {"ok": True})
        return self.error(404, "Not found.")

    def do_DELETE(self) -> None:
        route = urlsplit(self.path).path
        if not self.require_admin():
            return
        if not route.startswith("/api/admin/products/"):
            return self.error(404, "Not found.")
        product_id = unquote(route.rsplit("/", 1)[-1])
        with connect() as con:
            cur = con.execute("DELETE FROM products WHERE id=?", (product_id,))
            if not cur.rowcount:
                return self.error(404, "Watch not found.")
        self.send_json(200, {"ok": True})

    def create_session(self):
        token = secrets.token_urlsafe(32)
        SESSIONS[token] = time.time() + SESSION_SECONDS
        return self.send_json(200, {"ok": True}, {"Set-Cookie": self.cookie_header(token)})

    def validate_product(self, data: dict) -> dict:
        title = clean_text(data.get("title"), 120)
        model = clean_text(data.get("model"), 120)
        description = str(data.get("description") or "").strip()[:2000]
        image = str(data.get("image") or "").replace("\\", "/").strip()
        try:
            price = int(data.get("price"))
        except (TypeError, ValueError):
            raise ValueError("Enter a whole-number price in IQD.")
        stock_raw = data.get("stock")
        try:
            stock = None if stock_raw in (None, "") else int(stock_raw)
        except (TypeError, ValueError):
            raise ValueError("Quantity must be a whole number.")
        if not title or price <= 0 or price > 10_000_000_000:
            raise ValueError("Enter a watch name and a valid IQD price.")
        if stock is not None and stock < 0:
            raise ValueError("Quantity cannot be negative.")
        if not self.safe_image(image):
            raise ValueError("Choose a product photo from the shop or upload a new one.")
        return {
            "title": title, "model": model, "description": description, "price": price,
            "image": image, "stock": stock,
            "gender": "women" if data.get("gender") == "women" else "all",
            "featured": int(bool(data.get("featured"))),
            "is_bestseller": int(bool(data.get("is_bestseller"))),
            "is_new": int(bool(data.get("is_new"))),
            "active": int(bool(data.get("active", True))),
        }

    def safe_image(self, image: str) -> bool:
        if not image or image.startswith("/") or ".." in Path(image).parts:
            return False
        path = (ROOT / image).resolve()
        return path.is_file() and (path.parent == ROOT or path.parent == UPLOAD_DIR.resolve()) and path.suffix.lower() in IMAGE_EXTENSIONS

    def save_upload(self, image_data: str, filename: str) -> str:
        match = re.fullmatch(r"data:image/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)", image_data)
        if not match:
            raise ValueError("Upload a JPG, PNG or WebP image.")
        mime, encoded = match.groups()
        try:
            raw = base64.b64decode(encoded, validate=True)
        except Exception:
            raise ValueError("The image could not be read.")
        if not raw or len(raw) > 10 * 1024 * 1024:
            raise ValueError("Images must be 10 MB or smaller.")
        ext = {"jpeg": ".jpg", "png": ".png", "webp": ".webp"}[mime]
        valid = (
            (mime == "jpeg" and raw.startswith(b"\xff\xd8\xff"))
            or (mime == "png" and raw.startswith(b"\x89PNG\r\n\x1a\n"))
            or (mime == "webp" and len(raw) > 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP")
        )
        if not valid:
            raise ValueError("The file contents do not match an accepted image type.")
        name = uuid.uuid4().hex + ext
        (UPLOAD_DIR / name).write_bytes(raw)
        return "uploads/" + name

    def create_order(self, data: dict):
        customer = data.get("customer") or {}
        if not isinstance(customer, dict):
            raise ValueError("Enter customer and delivery details.")
        customer_name = clean_text(customer.get("customer_name"), 120)
        customer_phone = clean_text(customer.get("customer_phone"), 60)
        city = clean_text(customer.get("city"), 100)
        address = clean_text(customer.get("address"), 500)
        notes = str(customer.get("notes") or "").strip()[:2000]
        if not customer_name or not customer_phone or not city or not address:
            raise ValueError("Enter name, phone, city and full delivery address.")
        digits = re.sub(r"\D", "", customer_phone)
        if len(digits) < 7:
            raise ValueError("Enter a valid phone number.")
        requested = data.get("items")
        if not isinstance(requested, list) or not requested or len(requested) > 30:
            raise ValueError("Your bag is empty or has too many different watches.")
        quantities: dict[str, int] = {}
        for entry in requested:
            if not isinstance(entry, dict):
                raise ValueError("Invalid watch selection.")
            product_id = clean_text(entry.get("product_id"), 80)
            try:
                qty = int(entry.get("quantity"))
            except (TypeError, ValueError):
                raise ValueError("Enter a valid quantity.")
            if not product_id or qty < 1 or qty > 99:
                raise ValueError("Each quantity must be between 1 and 99.")
            quantities[product_id] = quantities.get(product_id, 0) + qty
            if quantities[product_id] > 99:
                raise ValueError("Each quantity must be 99 or less.")

        order_number = "RLX-" + datetime.now().strftime("%y%m%d") + "-" + secrets.token_hex(3).upper()
        items = []
        total = 0
        with connect() as con:
            con.execute("BEGIN IMMEDIATE")
            for product_id, quantity in quantities.items():
                row = con.execute("SELECT * FROM products WHERE id=? AND active=1", (product_id,)).fetchone()
                if row is None:
                    raise ValueError("A selected watch is no longer available. Refresh the shop and try again.")
                if row["stock"] is not None and quantity > row["stock"]:
                    raise ValueError("There is not enough stock for " + row["title"] + ".")
                line_total = int(row["price"]) * quantity
                total += line_total
                items.append({
                    "product_id": row["id"], "title": row["title"], "model": row["model"],
                    "description": row["description"], "image": row["image"],
                    "price": int(row["price"]), "quantity": quantity, "line_total": line_total,
                })
            con.execute(
                """INSERT INTO orders(order_number,created_at,customer_name,customer_phone,city,address,notes,total,items_json,status,payment_method)
                VALUES(?,?,?,?,?,?,?,?,?,'received','cash_on_delivery')""",
                (order_number, now_iso(), customer_name, customer_phone, city, address, notes, total,
                 json.dumps(items, ensure_ascii=False)),
            )
            for product_id, quantity in quantities.items():
                con.execute(
                    """UPDATE products SET stock=CASE WHEN stock IS NULL THEN NULL ELSE stock-? END,
                    sales_count=sales_count+? WHERE id=?""",
                    (quantity, quantity, product_id),
                )
        return self.send_json(201, {
            "order_number": order_number, "total": total, "items": items,
            "customer_name": customer_name, "customer_phone": customer_phone,
            "city": city, "address": address, "notes": notes,
        })

    def log_message(self, fmt: str, *args) -> None:
        # Keep request logs useful without printing order form data.
        super().log_message(fmt, *args)


def main() -> None:
    initialize()
    handler = partial(StoreHandler, directory=str(ROOT))
    server = ThreadingHTTPServer((HOST, PORT), handler)
    server.daemon_threads = True
    print(f"ROLEX watch shop is ready at http://{HOST}:{PORT}")
    print("Products and orders are stored in store.sqlite3.")
    if not PUBLIC_SITE_URL:
        print("For public image links in WhatsApp orders, set PUBLIC_SITE_URL when hosting the shop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ROLEX watch shop.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

