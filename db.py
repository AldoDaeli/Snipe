"""Akses database Neon Postgres pakai psycopg 3."""
import os
import secrets
from pathlib import Path

import psycopg
from flask import g
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

SCHEMA = Path(__file__).with_name("schema.sql")
CACHE_HOURS = int(os.getenv("CACHE_HOURS", "24"))
FEED_CACHE_MINUTES = 60
TZ = "Asia/Jakarta"


def conn():
    if "db" not in g:
        g.db = psycopg.connect(
            os.environ["DATABASE_URL"],
            row_factory=dict_row,
            autocommit=True,
            connect_timeout=10,
        )
    return g.db


def close(_exc=None):
    c = g.pop("db", None)
    if c is not None:
        c.close()


def init_app(app):
    app.teardown_appcontext(close)

    @app.cli.command("init-db")
    def init_db():
        """Buat tabel di Neon."""
        conn().execute(SCHEMA.read_text())
        print("Tabel siap.")


# ---------- checks ----------
def cached_result(ioc_type, value):
    """Hasil cek yang sama dalam CACHE_HOURS terakhir, kalau ada."""
    return conn().execute(
        """SELECT score, verdict, results FROM checks
           WHERE ioc_type = %s AND ioc_value = %s AND NOT cached
             AND created_at > now() - make_interval(hours => %s)
           ORDER BY created_at DESC LIMIT 1""",
        (ioc_type, value, CACHE_HOURS),
    ).fetchone()


def save_check(owner, ioc_type, value, score, verdict, results, cached=False):
    """Simpan hasil cek. Kembalikan token acak untuk alamat halaman Hasil."""
    token = secrets.token_urlsafe(9)  # 12 karakter, 72 bit acak: pendek tapi tidak bisa ditebak
    conn().execute(
        """INSERT INTO checks (owner, token, ioc_type, ioc_value, score, verdict, results, cached)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
        (owner, token, ioc_type, value, score, verdict, Jsonb(results), cached),
    )
    return token


def get_check(token):
    return conn().execute("SELECT * FROM checks WHERE token = %s", (token,)).fetchone()


def last_check(owner):
    return conn().execute(
        "SELECT * FROM checks WHERE owner = %s ORDER BY created_at DESC LIMIT 1", (owner,)
    ).fetchone()


def stats_today(owner):
    return conn().execute(
        f"""SELECT count(*) AS total,
                   count(*) FILTER (WHERE verdict = 'berbahaya') AS berbahaya
            FROM checks
            WHERE owner = %s
              AND created_at >= date_trunc('day', now() AT TIME ZONE '{TZ}') AT TIME ZONE '{TZ}'""",
        (owner,),
    ).fetchone()


def _filters(owner, verdict, q):
    where, params = ["owner = %s"], [owner]
    if verdict:
        where.append("verdict = %s")
        params.append(verdict)
    if q:
        esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("ioc_value ILIKE %s ESCAPE '\\'")
        params.append(f"%{esc}%")
    return " WHERE " + " AND ".join(where), params


def history(owner, verdict=None, q=None, page=1, per_page=20):
    where, params = _filters(owner, verdict, q)
    total = conn().execute(f"SELECT count(*) AS n FROM checks{where}", params).fetchone()["n"]
    rows = conn().execute(
        f"""SELECT token, ioc_type, ioc_value, score, verdict, created_at FROM checks{where}
            ORDER BY created_at DESC LIMIT %s OFFSET %s""",
        [*params, per_page, (page - 1) * per_page],
    ).fetchall()
    return rows, total


def history_all(owner, verdict=None, q=None, limit=10000):
    where, params = _filters(owner, verdict, q)
    return conn().execute(
        f"""SELECT ioc_type, ioc_value, score, verdict, created_at FROM checks{where}
            ORDER BY created_at DESC LIMIT %s""",
        [*params, limit],
    ).fetchall()


def blocklist(owner, days=30):
    return conn().execute(
        """SELECT DISTINCT ioc_type, ioc_value FROM checks
           WHERE owner = %s AND verdict = 'berbahaya' AND created_at > now() - make_interval(days => %s)
           ORDER BY ioc_type, ioc_value""",
        (owner, days),
    ).fetchall()


# ---------- feed cache ----------
def get_feed():
    row = conn().execute(
        """SELECT data FROM feed_cache
           WHERE id = 1 AND fetched_at > now() - make_interval(mins => %s)""",
        (FEED_CACHE_MINUTES,),
    ).fetchone()
    return row["data"] if row else None


def save_feed(items):
    conn().execute(
        """INSERT INTO feed_cache (id, data, fetched_at) VALUES (1, %s, now())
           ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, fetched_at = now()""",
        (Jsonb(items),),
    )
