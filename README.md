# ROLEX watch shop

A responsive English / Kurdish (Sorani) watch storefront with a SQLite order database, a password-protected owner dashboard, saved shopping cart, cash-on-delivery checkout, and prepared WhatsApp orders.

## Preview from VS Code

Open this folder in VS Code, then open index.html with your Live Server extension. The catalogue fallback loads all 43 photos from this folder using relative paths, so the storefront preview works inside a subfolder too. Cart and theme preferences save in that browser. To save real orders or use Admin, run the Python server below.

## Run the complete shop on Windows

Double-click start_shop.bat. It starts the local shop and opens the browser at http://127.0.0.1:8765. Keep the command window open while you use it. Python 3 is required. You can also run python server.py from a terminal in this folder, then open the address above.

On first launch, choose Admin and create a password with at least 12 characters.

## Catalogue and admin

The first server launch imports all 43 supplied watch photos. Each original photo is served directly from this folder. The initial IQD price is read from its filename (for example, 40000iqd becomes 40,000 IQD). The name is based on the remaining filename text. No model, description or stock quantity was included with the photos, so these fields start blank or “not specified”; add accurate details in Admin → Products.

The admin area can add or edit a watch, upload a JPG / PNG / WebP photo, set its price and stock, mark featured / best seller / new arrival, hide or remove a product, review orders and customer delivery details, and update order status. Passwords are stored as PBKDF2 hashes. Orders and catalogue edits are stored in store.sqlite3; back up that file regularly. Uploaded photos are stored in uploads.

## WhatsApp and public hosting

Checkout saves the order in SQLite and creates a unique order number before opening the prepared WhatsApp message for +964 751 057 2447. The customer can review the name, phone, order items, prices, quantities, total, city, address and notes, then press Send. A standard WhatsApp text link cannot attach images automatically. Public photo links are included only after hosting the shop and setting PUBLIC_SITE_URL.

The shop is local until hosted; other devices cannot reach 127.0.0.1. For public sales, deploy it behind HTTPS and set these environment values before starting the app:

    $env:PUBLIC_SITE_URL = "https://your-shop-domain.example"
    $env:COOKIE_SECURE = "1"
    python server.py

Use the exact HTTPS address customers will open for PUBLIC_SITE_URL. Do not expose the built-in Python web server directly to the public internet; place it behind a maintained HTTPS reverse proxy / production server and arrange database backups.