import csv
import io
import os
import re
import secrets
from datetime import timedelta
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, Response, abort, flash, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv()

import db  # noqa: E402  (butuh .env sudah dimuat)
import ioc as iocmod  # noqa: E402
import scoring  # noqa: E402
import sources  # noqa: E402

app = Flask(__name__, static_folder="public/static", static_url_path="/static")
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = os.getenv("FLASK_ENV_PROD", "0") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=365)

if os.getenv("TRUST_PROXY", "0") == "1":
    # Aktifkan kalau di belakang reverse proxy (Render, Railway, Nginx), supaya IP pengunjung benar
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

csrf = CSRFProtect(app)
limiter = Limiter(
    get_remote_address,
    app=app,
    storage_uri=os.getenv("RATELIMIT_STORAGE_URI", "memory://"),
)
db.init_app(app)

# Gambar atau video karakter di public/static/img/.
# Di Vercel, folder public/ disajikan CDN dan tidak ikut ke server Flask, jadi nama filenya
# diisi lewat environment: KARAKTER=karakter.mp4 (atau karakter.png). KARAKTER=1 sama dengan karakter.png.
KARAKTER_EXT = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp4", ".webm")


def _cari_karakter():
    val = os.getenv("KARAKTER", "").strip()
    if val == "1":
        return "karakter.png"
    if val and val != "0":
        name = Path(val).name  # cegah path traversal
        return name if name.lower().endswith(KARAKTER_EXT) else None
    for ext in KARAKTER_EXT:  # di laptop: cari file yang ada
        if Path(app.static_folder, "img", "karakter" + ext).exists():
            return "karakter" + ext
    return None


KARAKTER = _cari_karakter()

# Ikon di tab browser: public/static/img/favicon.png (bisa diganti lewat env FAVICON)
FAVICON = Path(os.getenv("FAVICON", "favicon.png")).name
KARAKTER_VIDEO = bool(KARAKTER and KARAKTER.lower().endswith((".mp4", ".webm")))
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{12,32}$")  # 12 karakter (baru) atau 32 (lama)
VERDICTS = ("berbahaya", "mencurigakan", "aman", "tidak_diketahui")
PER_PAGE = 20


# ---------- identitas pengunjung (tanpa login) ----------
def visitor():
    """ID acak per browser, disimpan di cookie sesi yang ditandatangani SECRET_KEY."""
    vid = session.get("vid")
    if not vid:
        vid = secrets.token_urlsafe(24)
        session["vid"] = vid
        session.permanent = True
    return vid


# ---------- filter template ----------
@app.template_filter("waktu_lalu")
def waktu_lalu(dt):
    if not dt:
        return ""
    detik = int((datetime.now(timezone.utc) - dt).total_seconds())
    if detik < 60:
        return "Baru saja"
    if detik < 3600:
        return f"{detik // 60} menit lalu"
    if detik < 86400:
        return f"{detik // 3600} jam lalu"
    if detik < 172800:
        return "Kemarin"
    return f"{detik // 86400} hari lalu"


@app.template_filter("defang")
def defang(value):
    return iocmod.defang(value or "")


@app.context_processor
def globals_():
    return {
        "LABEL": scoring.LABEL,
        "status_sumber": scoring.status_sumber,
        "KARAKTER": KARAKTER,
        "KARAKTER_VIDEO": KARAKTER_VIDEO,
        "FAVICON": FAVICON,
    }


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
        "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
    )
    return resp


# ---------- halaman 1: Cek ----------
def _feed():
    items = db.get_feed()
    if items is None:
        items = sources.recent_feed(6)
        # Simpan juga hasil kosong, supaya kalau URLhaus lambat atau gagal,
        # halaman berikutnya tidak menunggu API lagi sampai cache habis
        db.save_feed(items)
    return items


@app.get("/")
def cek():
    prefill = request.args.get("ioc", "")[: iocmod.MAX_LEN]
    return render_template(
        "cek.html",
        prefill=prefill,
        stats=db.stats_today(visitor()),
        terakhir=db.last_check(visitor()),
        feed=_feed(),
        page="cek",
    )


@app.post("/cek")
@limiter.limit(os.getenv("CHECK_LIMIT", "10 per minute;100 per day"))
def jalankan_cek():
    raw = request.form.get("ioc", "")
    try:
        ioc_type, value = iocmod.detect(raw)
    except iocmod.IOCError as e:
        flash(str(e), "error")
        return redirect(url_for("cek", ioc=raw[:200]))

    if ioc_type == "ip" and iocmod.is_private_ip(value):
        flash("Itu IP privat, lokal, atau alamat khusus, jadi nggak ada di database threat intel publik.", "error")
        return redirect(url_for("cek", ioc=value))

    owner = visitor()
    cached = db.cached_result(ioc_type, value)
    if cached:
        token = db.save_check(owner, ioc_type, value, cached["score"], cached["verdict"], cached["results"], cached=True)
    else:
        results = sources.lookup_all(ioc_type, value)
        score, verdict = scoring.nilai(results)
        token = db.save_check(owner, ioc_type, value, score, verdict, results)
    return redirect(url_for("hasil", token=token))


@app.errorhandler(429)
def terlalu_sering(_e):
    flash("Terlalu banyak pengecekan. Tunggu sebentar, lalu coba lagi.", "error")
    return redirect(url_for("cek"))


# ---------- halaman 2: Hasil ----------
@app.get("/hasil/<token>")
def hasil(token):
    # Token acak: tidak bisa ditebak, tapi tetap bisa dibagikan lewat link
    if not TOKEN_RE.match(token):
        abort(404)
    c = db.get_check(token)
    if not c:
        abort(404)
    return render_template(
        "hasil.html",
        c=c,
        ringkasan=scoring.ringkasan(c["results"], c["verdict"]),
        aksi=scoring.langkah(c["ioc_type"], c["ioc_value"], c["verdict"]),
        hash_kind=iocmod.hash_kind(c["ioc_value"]) if c["ioc_type"] == "hash" else None,
        page="hasil",
    )


@app.get("/hasil")
def hasil_terakhir():
    c = db.last_check(visitor())
    if not c:
        flash("Belum ada hasil. Cek sesuatu dulu.", "info")
        return redirect(url_for("cek"))
    return redirect(url_for("hasil", token=c["token"]))


# ---------- halaman 3: Riwayat ----------
def _args():
    verdict = request.args.get("vonis")
    verdict = verdict if verdict in VERDICTS else None
    q = request.args.get("q", "").strip()[:200] or None
    return verdict, q


@app.get("/riwayat")
def riwayat():
    verdict, q = _args()
    try:
        page = max(1, int(request.args.get("hal", 1)))
    except ValueError:
        page = 1
    rows, total = db.history(visitor(), verdict, q, page, PER_PAGE)
    pages = max(1, -(-total // PER_PAGE))
    return render_template(
        "riwayat.html",
        rows=rows,
        total=total,
        hal=page,
        pages=pages,
        vonis=verdict,
        q=q or "",
        page="riwayat",
    )


@app.get("/riwayat.csv")
def riwayat_csv():
    verdict, q = _args()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["waktu", "jenis", "indikator", "skor", "vonis"])
    for r in db.history_all(visitor(), verdict, q):
        value = r["ioc_value"]
        if value[:1] in ("=", "+", "-", "@"):
            value = "'" + value  # cegah formula injection di Excel
        w.writerow([r["created_at"].isoformat(), r["ioc_type"], value, r["score"], r["verdict"]])
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=snipe-riwayat.csv"},
    )


@app.get("/blocklist.txt")
def blocklist():
    rows = db.blocklist(visitor(), 30)
    lines = [
        "# SNIPE blocklist",
        f"# dibuat {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "# indikator berbahaya 30 hari terakhir",
    ]
    for jenis in ("ip", "domain", "url", "hash"):
        vals = [r["ioc_value"] for r in rows if r["ioc_type"] == jenis]
        if vals:
            lines.append(f"\n# {jenis}")
            lines.extend(vals)
    return Response("\n".join(lines) + "\n", mimetype="text/plain")


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.errorhandler(404)
def not_found(_e):
    return render_template("404.html", page=None), 404


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1")
