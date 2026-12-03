import base64
import hmac
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template_string,
    request,
    session,
    url_for,
)
from flask_sock import Sock
from sqlalchemy import event, func, inspect, or_, text
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError

from otp_broker import OTPBroker
from otp_core import match_signatures
from models import (
    DEFAULT_MESSAGE_PUB,
    AdminUser,
    DevicePing,
    DeviceUser,
    OTPMessage,
    db,
    generate_ws_token,
)

app = Flask(__name__)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _load_dotenv(path):
    """Load `KEY=VALUE` lines from `path` into os.environ.

    A .env is not read by gunicorn, uvicorn or pm2, which is why the documented
    deployment path puts every value in the pm2 `env` block
    (ecosystem.config.js). Reading the file here as well means one .env covers a
    local run and a box where editing the process manager is inconvenient.
    Real environment variables always win, so the pm2 block stays authoritative
    when both are present. Format support is deliberately minimal: comments,
    blank lines, an optional `export ` prefix and optional surrounding quotes.
    """
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError:
        return
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        name, separator, value = line.partition("=")
        name = name.strip()
        if not separator or not name:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if name not in os.environ:
            os.environ[name] = value


_load_dotenv(os.path.join(BASE_DIR, ".env"))

app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL",
    "sqlite:///" + os.path.join(BASE_DIR, "device_auth.db"),
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "raven-default-secret")
app.config["WS_AUTH_TOKEN"] = os.environ.get("WS_AUTH_TOKEN", "").strip() or None

# The base-URL terminal console (GET /) hands out live OTPs to whoever opens it,
# so it needs a gate. One hardcoded pair from the environment (or .env) is the
# smallest gate that works; there is no user database because there is exactly one
# operator. Unset credentials close the console rather than opening it.
CONSOLE_REALM = "SMS Console"


def _console_credential(name):
    return os.environ.get(name, "").strip()


def _console_auth_configured():
    return bool(_console_credential("SMS_CONSOLE_USERNAME")) and bool(
        _console_credential("SMS_CONSOLE_PASSWORD")
    )


def _password_matches(provided, expected):
    """Constant-time compare that survives non-ASCII input.

    compare_digest refuses str values containing non-ASCII characters, and a
    password is free text, so both sides are compared as UTF-8 bytes.
    """
    return hmac.compare_digest(
        str(provided).encode("utf-8"), str(expected).encode("utf-8")
    )


def _console_auth_failure():
    """Return a Response when the console must not be served, or None to proceed."""
    if not _console_auth_configured():
        return Response(
            "SMS console authentication is not configured on this server.\n"
            "Set SMS_CONSOLE_USERNAME and SMS_CONSOLE_PASSWORD in the environment "
            "(the pm2 `env` block) or in .env next to app.py, then restart the "
            "worker.\n",
            mimetype="text/plain",
            status=503,
        )

    scheme, _, raw_token = request.headers.get("Authorization", "").partition(" ")
    provided_user = ""
    provided_password = ""
    if scheme.lower() == "basic" and raw_token:
        try:
            decoded = base64.b64decode(raw_token.strip(), validate=True).decode(
                "utf-8", "replace"
            )
        except (TypeError, ValueError):
            decoded = ""
        provided_user, _, provided_password = decoded.partition(":")

    # Both halves are always compared: short-circuiting would leak which one was
    # wrong to anyone timing the response.
    user_ok = _password_matches(
        provided_user, _console_credential("SMS_CONSOLE_USERNAME")
    )
    password_ok = _password_matches(
        provided_password, _console_credential("SMS_CONSOLE_PASSWORD")
    )
    if user_ok and password_ok:
        return None

    return Response(
        "Authentication required.\n",
        mimetype="text/plain",
        status=401,
        headers={"WWW-Authenticate": f'Basic realm="{CONSOLE_REALM}", charset="UTF-8"'},
    )


db.init_app(app)
sock = Sock(app)
# Without a ping interval simple_websocket never probes an idle peer, so a client
# killed by nginx or a NAT timeout is never detected: it stays in app.ws_clients and
# its gthread slot stays blocked forever. Pinging makes it get closed and reaped.
app.config["SOCK_SERVER_OPTIONS"] = {
    "ping_interval": int(os.environ.get("WS_PING_INTERVAL", "25"))
}
app.ws_clients = {}  # connection_id -> {ws, user_id, phones, send_lock}
app.ws_clients_lock = threading.RLock()

MIN_SIGNATURE_FIELDS = 2


def _otp_retention_minutes():
    raw = os.environ.get("OTP_RETENTION_MINUTES", "30")
    try:
        return max(1, int(raw))
    except ValueError:
        return 30


def _norm_sig(value):
    if value is None:
        return ""
    # Fingerprints are retyped by hand in the admin panel and re-reported by
    # each PC, so the same identifier arrives with different casing depending
    # on who typed it. Matching was byte-exact, so a lowercase MAC or an
    # uppercase GUID failed to match the stored value and an already-registered
    # device was rejected with "Device not found". Compare case-insensitively.
    return str(value).strip().upper()


def _normalize_device_signatures(data):
    mac = _norm_sig(data.get("mac_address"))
    mb = _norm_sig(data.get("motherboard_serial"))
    guid = _norm_sig(data.get("machine_guid"))
    bios = _norm_sig(data.get("bios_serial"))
    count = sum(1 for v in (mac, mb, guid, bios) if v)
    return mac, mb, guid, bios, count


def _find_user_by_signatures(mac, mb, guid, bios):
    provided = {
        "mac_address": mac,
        "motherboard_serial": mb,
        "machine_guid": guid,
        "bios_serial": bios,
    }
    provided = {name: value for name, value in provided.items() if value}
    # norm_sig() upper-cases, so the prefilter must compare case-insensitively
    # too — a byte-exact SQL filter would never return a device stored with
    # different casing, and the device would look unregistered.
    clauses = [
        func.upper(getattr(DeviceUser, name)) == value
        for name, value in provided.items()
    ]
    if len(clauses) < MIN_SIGNATURE_FIELDS:
        return None, "insufficient"

    candidates = DeviceUser.query.filter(or_(*clauses)).all()
    return match_signatures(candidates, mac, mb, guid, bios)


def normalize_bd_phone(value):
    if value is None:
        return ""
    s = re.sub(r"[\s\-()]+", "", str(value).strip())
    if not s:
        return ""
    if s.startswith("+"):
        s = s[1:]
    digits = "".join(c for c in s if c.isdigit())
    if not digits:
        return ""
    if digits.startswith("00") and len(digits) > 8:
        digits = digits[2:]
    d = digits
    # Bangladesh: +8801XXXXXXXXX / 8801XXXXXXXXX / 88001XXXXXXXXX / 1XXXXXXXXX -> 01XXXXXXXXX
    if len(d) == 14 and d.startswith("88001"):
        d = d[3:]
    elif len(d) >= 12 and d.startswith("880") and len(d) > 3 and d[3] == "1":
        d = "0" + d[3:]
    elif len(d) == 10 and d[0] == "1":
        d = "0" + d
    # India: +91[6-9]XXXXXXXXX / 91[6-9]XXXXXXXXX / 910[6-9]XXXXXXXXX / 0[6-9]XXXXXXXXX -> 10-digit [6-9]XXXXXXXXX
    elif len(d) == 13 and d.startswith("910") and d[3] in "6789":
        d = d[3:]
    elif len(d) == 12 and d.startswith("91") and d[2] in "6789":
        d = d[2:]
    elif len(d) == 11 and d[0] == "0" and d[1] in "6789":
        d = d[1:]
    return d


NUMBER_WORD_TO_DIGIT = {
    "zero": "0",
    "oh": "0",
    "o": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}


def _extract_normalized_otp(raw):
    """Turn IVAC word OTPs / spaced digits into a digit string."""
    if raw is None:
        return ""
    text = str(raw).strip()
    if not text:
        return ""

    # 1) Number-word run (≥4 words): Five-Six-Nine-One-Two-Five → 569125
    tokens = re.findall(r"[a-z]+", text.lower())
    best = []
    current = []
    for tok in tokens:
        if tok in NUMBER_WORD_TO_DIGIT:
            current.append(NUMBER_WORD_TO_DIGIT[tok])
        else:
            if len(current) > len(best):
                best = current
            current = []
    if len(current) > len(best):
        best = current
    if len(best) >= 4:
        return "".join(best)

    # 2) Spaced/hyphenated digits: 2-5-7-0-0-7
    spaced = re.findall(r"(?:\d[\s\-]+){3,}\d", text)
    if spaced:
        return re.sub(r"\D", "", spaced[-1])

    # 3) Contiguous 4–8 digit block (last match), else longest digit run
    blocks = re.findall(r"\d{4,8}", text)
    if blocks:
        return blocks[-1]
    runs = re.findall(r"\d+", text)
    if runs:
        return max(runs, key=len)

    return ""


def _extract_otp_for_pub(raw, message_pub):
    """Extract OTP digits using publisher-specific rules (IVAC vs VFS)."""
    pub = str(message_pub or "").strip().upper()
    if pub == "IVAC":
        return _extract_normalized_otp(raw)
    m = re.search(r"\b(\d{6})\b", str(raw or ""))
    return m.group(1) if m else ""


def _format_bdt(dt=None):
    bdt_tz = timezone(timedelta(hours=6))
    if dt is None:
        now = datetime.now(bdt_tz)
    elif dt.tzinfo is None:
        now = dt.replace(tzinfo=timezone.utc).astimezone(bdt_tz)
    else:
        now = dt.astimezone(bdt_tz)
    return now.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+06:00"


def _add_missing_column(conn, cols, name, ddl, backfill=None):
    """Add one column unless it is already there, then run its backfill.

    gunicorn runs several workers and each of them imports this module, so every
    worker runs this migration at the same moment (preload_app is off on purpose).
    A duplicate-column error therefore means another worker won the race, not that
    this one failed — anything else, a lock or a bad statement, still raises.
    """
    if name in cols:
        return False
    try:
        conn.execute(text(ddl))
    except OperationalError as exc:
        if "duplicate column" not in str(exc).lower():
            raise
        return False
    if backfill:
        conn.execute(text(backfill))
    return True


def ensure_schema_columns():
    insp = inspect(db.engine)
    tables = set(insp.get_table_names())

    if "otp_message" in tables:
        cols = {c["name"] for c in insp.get_columns("otp_message")}
        with db.engine.begin() as conn:
            _add_missing_column(
                conn,
                cols,
                "message_pub",
                "ALTER TABLE otp_message ADD COLUMN message_pub VARCHAR(16) DEFAULT 'IVAC'",
                "UPDATE otp_message SET message_pub = 'IVAC' WHERE message_pub IS NULL",
            )

            # The store keeps one row per phone now: a new OTP overwrites
            # the existing row. Collapse any history first so the unique
            # index can be created.
            conn.execute(
                text(
                    "DELETE FROM otp_message WHERE id NOT IN "
                    "(SELECT MAX(id) FROM otp_message GROUP BY phone)"
                )
            )
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS ix_otp_message_phone "
                    "ON otp_message (phone)"
                )
            )
            _add_missing_column(
                conn,
                cols,
                "updated_at",
                "ALTER TABLE otp_message ADD COLUMN updated_at DATETIME",
                "UPDATE otp_message SET updated_at = created_at WHERE updated_at IS NULL",
            )
            _add_missing_column(
                conn,
                cols,
                "revision",
                "ALTER TABLE otp_message ADD COLUMN revision BIGINT",
                "UPDATE otp_message SET revision = id WHERE revision IS NULL",
            )
            _add_missing_column(
                conn,
                cols,
                "used",
                "ALTER TABLE otp_message ADD COLUMN used BOOLEAN NOT NULL DEFAULT FALSE",
            )
            _add_missing_column(
                conn,
                cols,
                "used_at",
                "ALTER TABLE otp_message ADD COLUMN used_at DATETIME",
            )
            _add_missing_column(
                conn,
                cols,
                "receiver",
                "ALTER TABLE otp_message ADD COLUMN receiver VARCHAR(20)",
                # Every existing row arrived on the line it is keyed by, which is
                # the only receiver value the rows carry until a newer forwarder
                # build states it explicitly.
                "UPDATE otp_message SET receiver = phone "
                "WHERE receiver IS NULL OR receiver = ''",
            )

    # The counter must never lag behind the rows it counts, and every
    # worker boots concurrently, so both statements are idempotent.
    with db.engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO otp_revision (id, value) "
                "SELECT 1, COALESCE((SELECT MAX(revision) FROM otp_message), 0) "
                "WHERE NOT EXISTS (SELECT 1 FROM otp_revision)"
            )
        )
        conn.execute(
            text(
                "UPDATE otp_revision SET value = "
                "(SELECT COALESCE(MAX(revision), 0) FROM otp_message) "
                "WHERE value < (SELECT COALESCE(MAX(revision), 0) FROM otp_message)"
            )
        )

    if "device_user" in tables:
        cols = {c["name"] for c in insp.get_columns("device_user")}
        with db.engine.begin() as conn:
            if "expires_at" not in cols:
                conn.execute(
                    text("ALTER TABLE device_user ADD COLUMN expires_at DATETIME")
                )
            if "ws_token" not in cols:
                conn.execute(
                    text("ALTER TABLE device_user ADD COLUMN ws_token VARCHAR(64)")
                )


def backfill_missing_ws_tokens():
    users = DeviceUser.query.filter(
        (DeviceUser.ws_token.is_(None)) | (DeviceUser.ws_token == "")
    ).all()
    if not users:
        return
    existing = {
        u.ws_token
        for u in DeviceUser.query.filter(DeviceUser.ws_token.isnot(None)).all()
        if u.ws_token
    }
    for user in users:
        token = generate_ws_token()
        while token in existing:
            token = generate_ws_token()
        user.ws_token = token
        existing.add(token)
    db.session.commit()


def _unregister_ws(connection_id, expected_ws=None, close_reason=1000, close_message="Connection closed"):
    """Remove a client from the registry and close its socket.

    Every removal must go through here. Popping the entry while leaving the socket
    open leaves the handler thread blocked in ws.receive() and the peer believing it
    is still connected, so the OTP simply never arrives again for that client.
    """
    with app.ws_clients_lock:
        client_data = app.ws_clients.get(connection_id)
        if client_data is None:
            return None
        if expected_ws is not None and client_data["ws"] is not expected_ws:
            return None
        app.ws_clients.pop(connection_id, None)

    ws = client_data["ws"]
    try:
        ws.close(close_reason, close_message)
    except Exception:
        pass
    return client_data


def _broadcast_otp(payload: dict):
    # Deduplicate the same arrival reaching this worker twice: the local
    # publish plus its Redis echo, or the poller re-reading a row this
    # worker already delivered. A number's row is reused, so the arrival
    # timestamp is the per-delivery identity.
    phone = normalize_bd_phone(payload.get("phone"))
    arrival_key = f"{phone}|{payload.get('last_updated')}"
    now = time.time()
    with app.ws_clients_lock:
        seen = getattr(app, "_otp_broadcast_seen", None)
        if seen is None:
            seen = {}
            app._otp_broadcast_seen = seen
        expired = [k for k, ts in seen.items() if now - ts > 60]
        for k in expired:
            seen.pop(k, None)
        if arrival_key in seen:
            return
        seen[arrival_key] = now

    ws_msg = json.dumps(payload)
    with app.ws_clients_lock:
        clients = list(app.ws_clients.items())

    delivered = 0
    dead = []
    for connection_id, client_data in clients:
        if phone not in client_data["phones"]:
            continue
        try:
            # The Redis subscriber thread and this client's handler thread both
            # write to the same socket, and simple_websocket's send() mutates
            # wsproto state then writes raw bytes with no lock of its own.
            # Without this, two writers interleave and the peer's frame parser
            # desyncs, silently discarding every later message.
            with client_data["send_lock"]:
                client_data["ws"].send(ws_msg)
            delivered += 1
        except Exception:
            dead.append((connection_id, client_data["ws"]))
            logging.getLogger(__name__).warning(
                "WS send failed for phone %s on connection %s (user %s)",
                phone,
                connection_id,
                client_data["user_id"],
                exc_info=True,
            )

    if delivered == 0:
        logging.getLogger(__name__).info(
            "OTP %s for phone %s matched no WebSocket subscription on this "
            "worker; %d client(s) connected here",
            payload.get("otp"),
            phone,
            len(clients),
        )

    for connection_id, client in dead:
        _unregister_ws(connection_id, expected_ws=client, close_reason=1011)


def _next_otp_revision():
    """Bump and return the monotonic OTP arrival counter.

    The delivery poller follows this counter instead of `otp_message.id`
    because a new OTP for a known number updates the existing row — the
    row id stays the same, so it cannot mark an arrival as seen.
    """
    # Seed the single counter row if it is missing (fresh database).
    db.session.execute(
        text(
            "INSERT INTO otp_revision (id, value) VALUES (1, 0) "
            "ON CONFLICT (id) DO NOTHING"
        )
    )
    db.session.execute(text("UPDATE otp_revision SET value = value + 1 WHERE id = 1"))
    return db.session.execute(
        text("SELECT value FROM otp_revision WHERE id = 1")
    ).scalar()


def _poll_otps_from_db(stop_event, interval=0.5):
    """Deliver OTPs that this worker never saw directly, by polling the shared table.

    This is the cross-worker delivery path. Every number has one row in
    `otp_message`, shared by every worker, so a worker can always deliver
    OTPs another worker ingested — no broker required.

    The cursor is the `revision` counter, not the row id: a new OTP for
    a known number updates the existing row, so the id stays the same and
    cannot mark an arrival as seen. Deduplicated against the same
    `_otp_broadcast_seen` map the broker path uses, so a client
    subscribed on several workers still receives each OTP exactly once.

    A worker with no WebSocket clients has nobody to deliver to, so it skips the
    query entirely. With Redis removed this poller is the only delivery path, so
    keeping idle workers quiet keeps database load proportional to how many bots
    are actually connected.
    """
    last_seen_revision = 0
    with app.app_context():
        try:
            last_seen_revision = db.session.query(
                func.max(OTPMessage.revision)
            ).scalar() or 0
        except Exception:
            # The schema is created further down at import time, so on a cold boot
            # the table may not exist yet. Start from 0 and re-check on each pass.
            db.session.rollback()
            last_seen_revision = 0

        while not stop_event.is_set():
            with app.ws_clients_lock:
                has_clients = bool(app.ws_clients)

            if not has_clients:
                stop_event.wait(interval)
                continue

            try:
                rows = (
                    db.session.query(OTPMessage)
                    .filter(OTPMessage.revision > last_seen_revision)
                    .order_by(OTPMessage.revision.asc())
                    .limit(500)
                    .all()
                )
                for row in rows:
                    last_seen_revision = row.revision
                    digits = _extract_otp_for_pub(row.otp_message, row.message_pub)
                    if not digits:
                        continue
                    _broadcast_otp(
                        {
                            "otp": digits,
                            "phone": row.phone,
                            "receiver": getattr(row, "receiver", None) or row.phone,
                            "last_updated": _format_bdt(row.updated_at),
                        }
                    )
                if rows:
                    db.session.remove()
            except Exception:
                db.session.remove()
                logging.getLogger(__name__).exception(
                    "OTP database poller hit an error; retrying"
                )

            stop_event.wait(interval)


def _start_db_poller():
    if os.environ.get("DISABLE_DB_OTP_POLLER"):
        return None
    interval = max(0.05, float(os.environ.get("OTP_POLL_INTERVAL", "0.5")))
    stop_event = threading.Event()
    thread = threading.Thread(
        target=_poll_otps_from_db,
        args=(stop_event, interval),
        name="otp-db-poller",
        daemon=True,
    )
    thread.start()
    return thread


otp_broker = OTPBroker(
    redis_url=os.environ.get("REDIS_URL"),
    on_message=_broadcast_otp,
)
# Redis is an optional accelerator. Without it the database poller below carries
# delivery on its own, so nothing here is a failure state.
if not otp_broker.distributed:
    logging.getLogger(__name__).info(
        "OTP delivery on this worker runs through the database poller "
        "(no usable REDIS_URL). Cross-worker delivery does not require Redis; "
        "setting REDIS_URL only makes it faster."
    )
elif not otp_broker.start():
    logging.getLogger(__name__).error(
        "OTP Redis subscriber failed to start on this worker — falling back to "
        "the database poller. Check REDIS_URL and that redis-server is running "
        "and accepting connections."
    )


def _drop_user_ws(user_id):
    with app.ws_clients_lock:
        connection_ids = [
            connection_id
            for connection_id, client_data in app.ws_clients.items()
            if client_data["user_id"] == user_id
        ]

    for connection_id in connection_ids:
        _unregister_ws(connection_id, close_reason=4003, close_message="Access revoked")


def _parse_subscription(raw_message):
    try:
        data = json.loads(raw_message)
    except (TypeError, ValueError):
        return None, "Invalid JSON"

    if not isinstance(data, dict) or data.get("action") != "subscribe":
        return None, "Expected a subscribe action"

    raw_phones = data.get("phones")
    if not isinstance(raw_phones, list) or not raw_phones:
        return None, "phones must be a non-empty array"

    phones = set()
    for raw_phone in raw_phones:
        if not isinstance(raw_phone, str):
            return None, "Each phone must be a string"
        phone = normalize_bd_phone(raw_phone)
        if not phone:
            return None, "Each phone must contain digits"
        phones.add(phone)

    return phones, None


def _serve_ws_connection(ws, user_id):
    otp_broker.start()
    connection_id = id(ws)
    with app.ws_clients_lock:
        app.ws_clients[connection_id] = {
            "ws": ws,
            "user_id": user_id,
            "phones": set(),
            "send_lock": threading.Lock(),
        }

    try:
        while True:
            raw_message = ws.receive()
            if raw_message is None:
                break

            phones, error = _parse_subscription(raw_message)
            if error:
                ws.send(json.dumps({"type": "error", "error": error}))
                continue

            with app.ws_clients_lock:
                client_data = app.ws_clients.get(connection_id)
                if not client_data or client_data["ws"] is not ws:
                    break
                client_data["phones"] = phones

            with client_data["send_lock"]:
                ws.send(
                    json.dumps(
                        {
                            "type": "subscribed",
                            "phones": sorted(phones),
                        }
                    )
                )
    except Exception:
        logging.getLogger(__name__).debug(
            "WS receive loop ended for connection %s (user %s)",
            connection_id,
            user_id,
            exc_info=True,
        )
    finally:
        _unregister_ws(connection_id, expected_ws=ws)


def _configure_sqlite_concurrency(dbapi_connection, _record):
    dbapi_connection.execute("PRAGMA busy_timeout=5000")


def _enable_sqlite_wal():
    """WAL cannot be set inside a transaction, so it needs its own connection."""
    raw = db.engine.raw_connection()
    try:
        raw.connection.execute("PRAGMA journal_mode=WAL")
    finally:
        raw.close()


def _run_startup_schema_setup():
    """Every worker runs this concurrently, so a check-then-insert would race and
    the UNIQUE violation would kill the worker. Retrying makes the loser recover."""
    for attempt in range(5):
        try:
            with db.session.begin_nested():
                db.create_all()
                ensure_schema_columns()
                backfill_missing_ws_tokens()
                if not AdminUser.query.filter_by(username="incomplete").first():
                    admin = AdminUser(username="incomplete")
                    admin.set_password(os.environ.get("ADMIN_PASSWORD", "Barhatta&2026"))
                    db.session.add(admin)
            db.session.commit()
            return
        except (IntegrityError, OperationalError) as exc:
            db.session.rollback()
            if attempt == 4:
                logging.getLogger(__name__).exception(
                    "Startup schema setup failed after 5 attempts; this worker "
                    "cannot serve requests reliably"
                )
                raise
            logging.getLogger(__name__).info(
                "Startup schema setup lost a race, retrying: %s",
                exc,
            )
            time.sleep(0.5)


with app.app_context():
    if db.engine.dialect.name == "sqlite":
        event.listen(db.engine, "connect", _configure_sqlite_concurrency)
        _enable_sqlite_wal()
    _run_startup_schema_setup()

# Started only after the schema exists, so the poller never races table creation.
# The poller is the correctness backstop: it makes delivery independent of Redis,
# which is what caused OTPs to silently stop reaching clients on other workers.
app.otp_db_poller = _start_db_poller()


# ── CLI Console HTML ───────────────────────────────────────────

CLI_CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SMS Server // CLI Console</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
  <style>
    * { box-sizing: border-box; }
    body {
      background-color: #0c0d0e;
      color: #39ff14;
      font-family: "Courier New", Courier, monospace;
      margin: 0;
      padding: 16px;
    }
    .term-box {
      max-width: 960px;
      margin: 0 auto;
      border: 1px solid #1f3b1f;
      border-radius: 6px;
      background: #000;
      box-shadow: 0 4px 20px rgba(0, 255, 0, 0.08);
      overflow: hidden;
    }
    .term-header {
      background: #111811;
      border-bottom: 1px solid #1f3b1f;
      padding: 10px 16px;
      color: #a3e635;
      font-weight: bold;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .term-actions {
      padding: 10px 16px;
      background: #0a0e0a;
      border-bottom: 1px solid #182a18;
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    button {
      background: #142814;
      color: #79f244;
      border: 1px solid #2d5a2d;
      padding: 6px 12px;
      font-family: inherit;
      font-size: 13px;
      cursor: pointer;
      border-radius: 3px;
    }
    button:hover { background: #1c3c1c; border-color: #39ff14; color: #fff; }
    .term-body {
      padding: 16px;
      min-height: 400px;
      max-height: 600px;
      overflow-y: auto;
      white-space: pre-wrap;
      word-break: break-all;
      color: #e2e8f0;
      font-size: 13px;
      line-height: 1.45;
    }
    .term-input-row {
      display: flex;
      border-top: 1px solid #1f3b1f;
      background: #0a0e0a;
      padding: 10px 16px;
      align-items: center;
      gap: 8px;
    }
    .term-prompt {
      color: #39ff14;
      font-weight: bold;
      user-select: none;
    }
    .term-input {
      flex: 1;
      background: transparent;
      border: none;
      color: #39ff14;
      font-family: inherit;
      font-size: 14px;
      outline: none;
    }
    .b-dim { color: #64748b; }

    /* Country-aware OTP picker */
    .modal-backdrop {
      position: fixed; inset: 0; background: rgba(2, 6, 2, 0.72);
      display: none; align-items: center; justify-content: center; z-index: 50;
    }
    .modal-backdrop.open { display: flex; }
    .modal-card {
      width: 360px; max-width: calc(100vw - 32px);
      background: #0b120b; border: 1px solid #2d5a2d; border-radius: 4px;
      padding: 16px; color: #e2e8f0; box-shadow: 0 18px 50px rgba(0, 0, 0, .55);
    }
    .modal-card h3 { margin: 0 0 12px; font-size: 13px; color: #79f244; letter-spacing: .05em; }
    .modal-row { display: flex; gap: 8px; margin-bottom: 10px; }
    .modal-card select, .modal-card input {
      background: #060b06; color: #e2e8f0; border: 1px solid #2d5a2d;
      border-radius: 3px; padding: 7px 8px; font-family: inherit; font-size: 13px; outline: none;
    }
    .modal-card select { width: 168px; }
    .modal-card input { flex: 1; min-width: 0; }
    .modal-card select:focus, .modal-card input:focus { border-color: #39ff14; }
    .modal-hint { font-size: 11px; color: #64748b; margin-bottom: 12px; line-height: 1.45; }
    .modal-actions { display: flex; justify-content: flex-end; gap: 8px; }
  </style>
</head>
<body>
  <div class="term-box">
    <div class="term-header">
      <span>SMS SERVER // CLI CONSOLE</span>
      <span class="b-dim" id="clock"></span>
    </div>
    <div class="term-actions">
      <button onclick="runCommand('pings')">📡 View Ping Messages</button>
      <button onclick="promptOtp()">🔑 Retrieve OTP</button>
      <button onclick="runCommand('messages')">📨 Recent OTP Messages</button>
      <button onclick="runCommand('health')">🩺 Server Health</button>
      <button onclick="clearScreen()">🧹 Clear</button>
    </div>
    <div class="term-body" id="screen">Ready. Type a command below or click an action button above.
Available commands:
  • pings               : View SIM relay heartbeat ping messages
  • otp &lt;phone&gt; [--peek] : Retrieve active OTP (any country; needs no publisher)
                            A plain read consumes it; --peek leaves it for the next reader
  • messages            : List recent OTP messages
  • health              : Show server diagnostics & fanout path
  • clear               : Clear output screen
  • help                : Display this help message
</div>
    <div class="term-input-row">
      <span class="term-prompt">sms-cli&gt;</span>
      <input type="text" id="cmdInput" class="term-input" placeholder="Type command (e.g. 'pings' or 'otp +919876543210') and press Enter" autofocus autocomplete="off" />
      <button onclick="submitInput()">Enter</button>
    </div>
  </div>

  <div class="modal-backdrop" id="otpModal">
    <div class="modal-card">
      <h3>RETRIEVE OTP</h3>
      <div class="modal-row">
        <select id="otpCountry" onchange="syncOtpHint()"></select>
        <input type="tel" id="otpNumber" autocomplete="off" inputmode="numeric"
               onkeydown="if(event.key==='Enter'){event.preventDefault();confirmOtp();}if(event.key==='Escape')closeOtpPicker();" />
      </div>
      <div class="modal-hint" id="otpHint"></div>
      <div class="modal-actions">
        <button onclick="closeOtpPicker()">Cancel</button>
        <button onclick="confirmOtp(true)">Peek Only</button>
        <button onclick="confirmOtp()">Get OTP (consumes)</button>
      </div>
    </div>
  </div>

  <script>
    // The console speaks Dhaka time, like the rest of the relay network.
    const BDT_CLOCK = new Intl.DateTimeFormat('en-GB', {
      timeZone: 'Asia/Dhaka',
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
    });

    function updateClock() {
      const parts = {};
      BDT_CLOCK.formatToParts(new Date()).forEach(p => { parts[p.type] = p.value; });
      document.getElementById('clock').textContent =
        parts.year + '-' + parts.month + '-' + parts.day + ' ' +
        parts.hour + ':' + parts.minute + ':' + parts.second + ' BDT (Asia/Dhaka)';
    }
    setInterval(updateClock, 1000); updateClock();

    const screen = document.getElementById('screen');
    const input = document.getElementById('cmdInput');

    function log(msg, color) {
      const line = document.createElement('div');
      if (color) line.style.color = color;
      line.textContent = msg;
      screen.appendChild(line);
      screen.scrollTop = screen.scrollHeight;
    }

    function clearScreen() {
      screen.innerHTML = '';
      log("Console cleared.", "#64748b");
    }

    // Countries the relays actually use (plus a few common ones). The picker
    // builds a full +<code><number> value; the server then matches the number in
    // whichever form the relay stored it, so nothing else has to be typed.
    const OTP_COUNTRIES = [
      { code: "880", name: "Bangladesh (+880)", local: "017XXXXXXXX" },
      { code: "91", name: "India (+91)", local: "9876543210" },
      { code: "977", name: "Nepal (+977)", local: "98XXXXXXXX" },
      { code: "94", name: "Sri Lanka (+94)", local: "7XXXXXXXX" },
      { code: "92", name: "Pakistan (+92)", local: "3XXXXXXXXX" },
      { code: "971", name: "UAE (+971)", local: "5XXXXXXXX" },
      { code: "966", name: "Saudi Arabia (+966)", local: "5XXXXXXXX" },
      { code: "60", name: "Malaysia (+60)", local: "1XXXXXXXXX" },
      { code: "65", name: "Singapore (+65)", local: "XXXXXXXX" },
      { code: "66", name: "Thailand (+66)", local: "8XXXXXXXX" },
      { code: "62", name: "Indonesia (+62)", local: "8XXXXXXXXX" },
      { code: "63", name: "Philippines (+63)", local: "9XXXXXXXXX" },
      { code: "84", name: "Vietnam (+84)", local: "9XXXXXXXX" },
      { code: "39", name: "Italy (+39)", local: "3XXXXXXXXX" },
      { code: "371", name: "Latvia (+371)", local: "2XXXXXXX" },
      { code: "359", name: "Bulgaria (+359)", local: "8XXXXXXXX" },
      { code: "44", name: "United Kingdom (+44)", local: "7XXXXXXXXX" },
      { code: "49", name: "Germany (+49)", local: "1XXXXXXXXXX" },
      { code: "1", name: "USA / Canada (+1)", local: "XXXXXXXXXX" },
    ];

    let otpCountriesLoaded = false;

    function openOtpPicker() {
      const sel = document.getElementById('otpCountry');
      if (!otpCountriesLoaded) {
        OTP_COUNTRIES.forEach(c => {
          const opt = document.createElement('option');
          opt.value = c.code;
          opt.textContent = c.name;
          if (c.code === '880') opt.selected = true;
          sel.appendChild(opt);
        });
        otpCountriesLoaded = true;
      }
      document.getElementById('otpNumber').value = '';
      syncOtpHint();
      document.getElementById('otpModal').classList.add('open');
      setTimeout(() => document.getElementById('otpNumber').focus(), 30);
    }

    // Toolbar button entry point (name kept for the existing onclick).
    function promptOtp() {
      openOtpPicker();
    }

    function closeOtpPicker() {
      document.getElementById('otpModal').classList.remove('open');
    }

    function otpCountryEntry() {
      const code = document.getElementById('otpCountry').value;
      return OTP_COUNTRIES.find(c => c.code === code) || OTP_COUNTRIES[0];
    }

    function syncOtpHint() {
      const c = otpCountryEntry();
      document.getElementById('otpNumber').placeholder = c.local;
      document.getElementById('otpHint').textContent =
        'Country code +' + c.code +
        ' — a leading 0 is optional, and the number is matched whether the relay stored it with or without the country code.';
    }

    function confirmOtp(peek) {
      const c = otpCountryEntry();
      const typed = (document.getElementById('otpNumber').value || '').trim();
      if (!typed) return;
      let digits = typed.replace(/[^0-9]/g, '');
      // Tolerate a pasted full number: 8801…, 008801…, 01891… all collapse to one.
      if (digits.indexOf('00' + c.code) === 0) {
        digits = digits.slice(2 + c.code.length);
      } else if (digits.indexOf(c.code) === 0 && digits.length > c.code.length + 6) {
        digits = digits.slice(c.code.length);
      }
      digits = digits.replace(/^0+/, '');
      if (!digits) return;
      closeOtpPicker();
      runCommand('otp +' + c.code + digits + (peek ? ' --peek' : ''));
    }

    async function runCommand(raw) {
      const cmd = raw.trim();
      if (!cmd) return;
      log("\\nsms-cli> " + cmd, "#39ff14");

      const parts = cmd.split(/\\s+/);
      const action = parts[0].toLowerCase();
      const arg = parts.slice(1).join(" ");

      if (action === "clear") {
        clearScreen();
        return;
      }
      if (action === "help") {
        log("Commands:\\n  pings          - View device ping messages\\n  otp <phone>    - Retrieve latest OTP for phone\\n  messages       - View recent messages\\n  health         - Check server health\\n  clear          - Clear console", "#a3e635");
        return;
      }
      if (action === "pings" || action === "ping") {
        try {
          const res = await fetch("/api/ping");
          const data = await res.json();
          const list = data.pings || [];
          if (list.length === 0) {
            log("No device pings recorded yet.", "#f59e0b");
            return;
          }
          let out = "═".repeat(88) + "\\n";
          out += "PHONE        | SIM SLOT | STATUS | INTERVAL | LAST PING (BDT)     | MESSAGE\\n";
          out += "─".repeat(88) + "\\n";
          list.forEach(p => {
            const slotStr = p.slot !== null ? "SIM " + (p.slot + 1) : "SIM ?";
            out += (p.phone || "").padEnd(12) + " | " +
                   slotStr.padEnd(8) + " | " +
                   (p.status || "online").padEnd(6) + " | " +
                   ((p.interval_minutes || 15) + "m").padEnd(8) + " | " +
                   ((p.updated_at || "").substring(0, 19).replace("T", " ")).padEnd(19) + " | " +
                   (p.message || "") + "\\n";
          });
          out += "═".repeat(88) + "\\nTotal: " + list.length + " relay(s)";
          log(out, "#e2e8f0");
        } catch (err) {
          log("Error fetching pings: " + err.message, "#ff6b7a");
        }
        return;
      }
      if (action === "otp") {
        // Number only: the freshest row is returned whatever its publisher, so
        // the console never asks for message_pub. An optional second token is
        // still accepted and ignored, so old muscle memory keeps working.
        // `--peek` reads the code without consuming it, so an operator can look
        // without spending the OTP a waiting bot is about to use.
        let phone = parts[1] || "";
        let peek = false;
        if (phone === "--peek" || phone === "peek") {
          phone = parts[2] || "";
          peek = true;
        } else if (parts[2] === "--peek" || parts[2] === "peek") {
          peek = true;
        }
        if (!phone) {
          log("Usage: otp <phone_number> [--peek]   (or click 🔑 Retrieve OTP for a country picker)", "#f59e0b");
          return;
        }
        try {
          const qs = peek ? "?peek=1" : "";
          const res = await fetch("/api/messages/" + encodeURIComponent(phone) + qs);
          const data = await res.json();
          if (!data || !data.message) {
            log("No active OTP found for phone: " + phone, "#f59e0b");
          } else {
            let out = "─".repeat(50) + "\\n";
            out += "Requested:    " + phone + "\\n";
            out += "Receiver:     " + (data.receiver || phone) + "\\n";
            out += "OTP Code:     " + data.message + "\\n";
            out += "Publisher:    " + (data.message_pub || "IVAC") + "\\n";
            out += "Last Updated: " + (data.last_updated || "N/A") + " BDT\\n";
            out += "Revision:     " + (data.revision || 0) + "\\n";
            out += "Used:         " + (data.used ? "true (already consumed)" : "false (latest/fresh)") + "\\n";
            out += "Read:         " + (peek ? "peek — the code was left unconsumed" : "consumed by this request") + "\\n";
            out += "─".repeat(50);
            log(out, "#a3e635");
          }
        } catch (err) {
          log("Error retrieving OTP: " + err.message, "#ff6b7a");
        }
        return;
      }
      if (action === "messages") {
        try {
          const res = await fetch("/api/messages");
          const data = await res.json();
          const msgs = data.messages || [];
          if (msgs.length === 0) {
            log("No recent messages in retention window.", "#f59e0b");
            return;
          }
          let out = "═".repeat(84) + "\\n";
          out += "RECEIVER     | PUB  | USED  | REVISION | LAST UPDATED (BDT)\\n";
          out += "─".repeat(84) + "\\n";
          msgs.forEach(m => {
            // The line the SMS landed on, with the polled key beside it when the
            // two differ (a country-code variant, or a fan-out line).
            const line = m.receiver || m.phone || "";
            const label = line + (m.phone && m.phone !== line ? " (" + m.phone + ")" : "");
            out += label.padEnd(12) + " | " +
                   (m.message_pub || "").padEnd(4) + " | " +
                   (m.used ? "YES  " : "NO   ") + " | " +
                   String(m.revision || 0).padEnd(8) + " | " +
                   ((m.last_updated || "").substring(0, 19).replace("T", " ")) + "\\n";
          });
          out += "═".repeat(84);
          log(out, "#e2e8f0");
        } catch (err) {
          log("Error fetching messages: " + err.message, "#ff6b7a");
        }
        return;
      }
      if (action === "health") {
        try {
          const res = await fetch("/api/health");
          const data = await res.json();
          log(JSON.stringify(data, null, 2), "#a3e635");
        } catch (err) {
          log("Error fetching health: " + err.message, "#ff6b7a");
        }
        return;
      }
      if (/^(\\+?880|0)?1[3-9]\\d{8}$/.test(cmd) || /^(\\+?91|0)?[6-9]\\d{9}$/.test(cmd) || /^\\+\\d{7,15}$/.test(cmd)) {
        runCommand("otp " + cmd);
        return;
      }
      log("Unknown command: '" + cmd + "'. Type 'help' for available commands.", "#ff6b7a");
    }

    function submitInput() {
      const val = input.value;
      input.value = "";
      runCommand(val);
    }
    input.addEventListener("keydown", function(e) {
      if (e.key === "Enter") submitInput();
    });
  </script>
</body>
</html>
"""


# ── Health / Root CLI Console ──────────────────────────────────


@app.route("/")
def index():
    accept = request.headers.get("Accept", "")
    user_agent = request.headers.get("User-Agent", "").lower()

    if "curl" in user_agent or "httpie" in user_agent or "text/plain" in accept:
        base = request.host_url.rstrip("/")
        text = f"""=== SMS Server CLI Console ===
Base URL: {base}

Endpoints:
  GET  /api/ping             - List all device pings (JSON)
  GET  /api/ping/<phone>     - Get ping for phone (JSON)
  GET  /api/console/pings    - Relay heartbeat table (Basic auth; ?format=json)
  GET  /api/messages         - List recent OTP messages (JSON)
  GET  /api/messages/<phone> - Retrieve latest OTP for phone (JSON)
  GET  /<phone>              - Direct OTP lookup for phone (Text / JSON)
  GET  /api/health           - Server health check (JSON)

Terminal CLI:
  Run `python cli.py` in terminal for interactive CLI controller.
"""
        return Response(text, mimetype="text/plain")

    if "application/json" in accept and "text/html" not in accept:
        return jsonify(
            {
                "service": "sms_server",
                "status": "online",
                "endpoints": {
                    "messages": "/api/messages",
                    "messages_by_phone": "/api/messages/<phone>",
                    "pings": "/api/ping",
                    "ping_by_phone": "/api/ping/<phone>",
                    "console_pings": "/api/console/pings",
                    "direct_otp": "/<phone>",
                    "health": "/api/health",
                },
                "cli": "Run `python cli.py` in terminal for interactive controller",
            }
        )

    # Only the console page reads live OTPs, so only this branch needs a gate.
    # The plain-text and JSON branches just list endpoints and carry no data;
    # gating them would break the `curl <base>/` smoke check for no gain.
    auth_failure = _console_auth_failure()
    if auth_failure is not None:
        return auth_failure

    return render_template_string(CLI_CONSOLE_HTML)


@app.route("/<phone>", methods=["GET"])
def direct_get_otp(phone):
    cleaned = re.sub(r"[\s\-()]+", "", str(phone or "").strip())
    if cleaned.startswith("+"):
        cleaned = cleaned[1:]
    if not cleaned or not re.fullmatch(r"\d{7,15}", cleaned):
        return jsonify({"error": "Invalid phone number format"}), 404

    norm = normalize_bd_phone(phone) or cleaned
    user_agent = request.headers.get("User-Agent", "").lower()
    accept = request.headers.get("Accept", "")

    resp, status_code = api_get_messages(norm)
    data = resp.get_json() if hasattr(resp, "get_json") else {}

    if ("curl" in user_agent or "text/plain" in accept) and "application/json" not in accept:
        digits = data.get("message")
        if digits:
            return Response(f"{digits}\n", mimetype="text/plain", status=status_code)
        return Response("NO_OTP_FOUND\n", mimetype="text/plain", status=status_code)

    return resp, status_code


@app.route("/api/health")
def api_health():
    with app.ws_clients_lock:
        ws_clients = len(app.ws_clients)

    # "redis_configured" alone used to look healthy on a worker whose Redis
    # subscriber had died. Report the two separately, plus which delivery path is
    # actually carrying OTPs, because that is what determines whether a client on
    # this worker gets its OTP at all.
    poller_alive = bool(
        getattr(app, "otp_db_poller", None) and app.otp_db_poller.is_alive()
    )
    if otp_broker.subscriber_alive:
        fanout = "redis"
    elif poller_alive:
        fanout = "db-poller"
    else:
        fanout = "local-only"

    return (
        jsonify(
            {
                "service": "sms",
                "pid": os.getpid(),
                # Redis is an optional accelerator; delivery does not need it.
                "redis_configured": otp_broker.distributed,
                "redis_subscriber_alive": otp_broker.subscriber_alive,
                "otp_fanout": fanout,
                "db_poller_alive": poller_alive,
                "ws_clients": ws_clients,
                "database": app.config["SQLALCHEMY_DATABASE_URI"].split("://", 1)[0],
                # Every timestamp this service emits is Dhaka time, even though
                # the columns store naive UTC. Say so, so clients stop guessing.
                "timezone": "Asia/Dhaka",
                "utc_offset": "+06:00",
                "server_time": _format_bdt(),
            }
        ),
        200,
    )


# ── Device register / authenticate ─────────────────────────────


@app.route("/api/register", methods=["POST"])
def api_register():
    data = request.json
    if not data:
        return jsonify({"error": "Invalid payload"}), 400

    name = (data.get("name") or "").strip()
    mac, mb, guid, bios, sig_count = _normalize_device_signatures(data)

    if not name:
        return jsonify({"error": "Missing device name"}), 400
    if sig_count < MIN_SIGNATURE_FIELDS:
        return jsonify(
            {"error": "At least 2 device signature fields are required"}
        ), 400

    existing = DeviceUser.query.filter_by(mac_address=mac).first()
    if existing and mac:
        return jsonify(
            {
                "error": "License already registered",
                "is_active": existing.is_active,
            }
        ), 409

    user = DeviceUser(
        name=name,
        mac_address=mac,
        motherboard_serial=mb,
        machine_guid=guid,
        bios_serial=bios,
        ws_token=generate_ws_token(),
        is_active=False,
    )
    db.session.add(user)
    db.session.commit()
    return jsonify(
        {
            "message": "Registration successful. Waiting for admin approval.",
            "user_id": user.id,
        }
    ), 201


@app.route("/api/authenticate", methods=["POST"])
def api_authenticate():
    data = request.json
    if not data:
        return jsonify({"error": "Invalid payload"}), 400

    mac, mb, guid, bios, sig_count = _normalize_device_signatures(data)
    if sig_count < MIN_SIGNATURE_FIELDS:
        return jsonify(
            {"error": "At least 2 device signature fields are required"}
        ), 400

    user, match_error = _find_user_by_signatures(mac, mb, guid, bios)

    if not user:
        if match_error == "ambiguous":
            return jsonify({"error": "Ambiguous device fingerprint"}), 409
        return jsonify({"error": "Device not found"}), 404

    if user.expires_at and user.expires_at <= datetime.utcnow():
        user.is_active = False
        db.session.commit()
        _drop_user_ws(user.id)
        return jsonify({"error": "Access expired", "status": "expired"}), 403

    if not user.is_active:
        return jsonify(
            {"error": "Account pending admin approval", "status": "inactive"}
        ), 403

    user.ensure_ws_token()
    db.session.commit()
    return jsonify(
        {
            "message": "Authentication successful",
            "status": "active",
            "user": {"id": user.id, "name": user.name},
            "ws_token": user.ws_token,
        }
    ), 200


# ── Device / SIM Ping HTTP ───────────────────────────────────────


def _record_device_ping(phone, slot=None, interval_minutes=15, status="online", message=None):
    if not phone:
        return None
    phone = normalize_bd_phone(phone) or str(phone).strip()
    now = datetime.utcnow()
    row = DevicePing.query.filter_by(phone=phone).first()
    if not row:
        row = DevicePing(phone=phone)
        db.session.add(row)
    if slot is not None:
        try:
            row.slot = int(slot)
        except (ValueError, TypeError):
            pass
    if interval_minutes is not None:
        try:
            row.interval_minutes = int(interval_minutes)
        except (ValueError, TypeError):
            pass
    row.status = str(status or "online")[:50]
    if message is not None:
        row.message = str(message)[:199]
    row.updated_at = now
    db.session.commit()
    return row


@app.route("/api/ping", methods=["POST"])
@app.route("/api/ping/", methods=["POST"])
def api_device_ping():
    data = request.json or {}
    if not data:
        return jsonify({"error": "Invalid payload"}), 400

    phone = normalize_bd_phone(data.get("phone"))
    if not phone:
        return jsonify({"error": "Missing or invalid phone"}), 400

    slot = data.get("slot")
    interval = data.get("interval_minutes") or data.get("interval")
    status = data.get("status") or "online"
    message = data.get("message")

    if not message:
        slot_str = f"SIM {int(slot) + 1}" if slot is not None else "SIM ?"
        message = f"PING | phone={phone} | {slot_str} | status={status}"

    row = _record_device_ping(
        phone=phone,
        slot=slot,
        interval_minutes=interval or 15,
        status=status,
        message=message,
    )

    return (
        jsonify(
            {
                "success": True,
                "message": "Ping recorded successfully",
                "ping": row.to_dict(),
            }
        ),
        200,
    )


@app.route("/api/ping", methods=["GET"])
@app.route("/api/ping/", methods=["GET"])
def api_list_pings():
    rows = DevicePing.query.order_by(DevicePing.updated_at.desc()).all()
    return jsonify({"pings": [r.to_dict() for r in rows]}), 200


@app.route("/api/ping/<phone>", methods=["GET"], strict_slashes=False)
def api_get_ping(phone):
    variants = phone_lookup_variants(phone, request.args.get("dial")) or [str(phone or "").strip()]
    row = (
        DevicePing.query.filter(DevicePing.phone.in_(variants))
        .order_by(DevicePing.updated_at.desc(), DevicePing.id.desc())
        .first()
    )
    if not row:
        return jsonify({"error": "Ping record not found"}), 404
    return jsonify({"ping": row.to_dict()}), 200


# ── Authenticated relay feed ───────────────────────────────────


PING_TABLE_RULE = "─" * 88
PING_TABLE_END = "═" * 88


def _ping_feed_rows():
    """Every relay heartbeat, newest first, with a ready-made SIM label."""
    out = []
    for row in DevicePing.query.order_by(DevicePing.updated_at.desc()).all():
        data = row.to_dict()
        slot = data.get("slot")
        data["slot_label"] = f"SIM {int(slot) + 1}" if slot is not None else "SIM ?"
        out.append(data)
    return out


def _pings_as_text(rows):
    """The same table the console and `sms-cli pings` print."""
    lines = [
        PING_TABLE_RULE,
        f"{'PHONE':<13} | {'SIM SLOT':<8} | {'STATUS':<7} | {'INTERVAL':<8} | "
        f"{'LAST PING (BDT)':<19} | MESSAGE",
        PING_TABLE_RULE,
    ]
    for row in rows:
        stamp = str(row.get("updated_at") or "")[:19].replace("T", " ")
        interval = f"{row.get('interval_minutes') or 15}m"
        lines.append(
            f"{str(row.get('phone') or ''):<13} | "
            f"{str(row.get('slot_label') or 'SIM ?'):<8} | "
            f"{str(row.get('status') or 'online'):<7} | "
            f"{interval:<8} | {stamp:<19} | {row.get('message') or ''}"
        )
    lines.append(PING_TABLE_END)
    lines.append(f"Total: {len(rows)} relay(s)")
    return "\n".join(lines) + "\n"


@app.route("/api/console/pings", methods=["GET"], strict_slashes=False)
def api_console_pings():
    """Relay heartbeats for scripts, behind the console's Basic-auth pair.

    The console page renders this table in a browser; scripts want the same
    data without scraping HTML, so this endpoint answers with the table
    (default) or, with ?format=json, the structured rows. Credentials are the
    single hardcoded pair the console already uses:
    SMS_CONSOLE_USERNAME / SMS_CONSOLE_PASSWORD from the environment or .env.
    Unset credentials close the endpoint (503) instead of exposing relay data.
    """
    auth_failure = _console_auth_failure()
    if auth_failure is not None:
        return auth_failure

    rows = _ping_feed_rows()
    if (request.args.get("format") or "").strip().lower() == "json":
        return (
            jsonify(
                {
                    "total": len(rows),
                    "timezone": "Asia/Dhaka",
                    "generated_at": _format_bdt(),
                    "pings": rows,
                }
            ),
            200,
        )
    return Response(_pings_as_text(rows), mimetype="text/plain")


# ── SMS OTP HTTP ───────────────────────────────────────────────


@app.route("/api/messages", methods=["POST"])
@app.route("/api/messages/", methods=["POST"])
def api_add_message():
    data = request.json
    if not data:
        return jsonify({"error": "Invalid payload"}), 400

    # `phone` is the canonical key, but the relay README documents the same value
    # as `receiver_phone`, so an app that sends only that name is accepted rather
    # than rejected with "Missing phone or message".
    phone = normalize_bd_phone(
        data.get("phone")
        or data.get("receiver_phone")
        or data.get("receiverPhone")
    )
    message = data.get("message")
    if not phone or not message:
        return jsonify({"error": "Missing phone or message"}), 400

    # Publisher: canonical snake_case `message_pub` wins; `messagePub` is accepted
    # only for backward compatibility. Clients should send exactly one.
    raw_pub = data.get("message_pub")
    if raw_pub is None or not str(raw_pub).strip():
        raw_pub = data.get("messagePub")
    raw_pub_upper = str(raw_pub or "").strip().upper()

    # Safeguard: if forwarder sent a heartbeat ping to /api/messages, record it
    # without corrupting the OTP table or publishing false OTPs.
    if raw_pub_upper == "PING" or str(message).startswith("PING |"):
        row = _record_device_ping(phone, message=str(message)[:199])
        return (
            jsonify(
                {
                    "success": True,
                    "message": "Ping recorded successfully",
                    "ping": row.to_dict() if row else None,
                }
            ),
            200,
        )

    message_pub = raw_pub_upper
    if message_pub not in ("VFS", "IVAC"):
        message_pub = DEFAULT_MESSAGE_PUB

    # The line that received the SMS. The Android forwarder sends it as `phone`
    # and calls its own parameter `receiverPhone`; `receiver_phone` is that name
    # as the README documents it, and `receiver` lets a caller be explicit.
    # Whichever arrives, the row key stays `phone`, so one line still owns one
    # row and nothing about the existing upsert changes.
    receiver = normalize_bd_phone(
        data.get("receiver")
        or data.get("receiver_phone")
        or data.get("receiverPhone")
    ) or phone

    message = str(message)[:199]
    # One row per phone: an OTP for a known number overwrites the
    # previous one instead of appending a second row.
    now = datetime.utcnow()
    revision = _next_otp_revision()
    db.session.execute(
        text(
            """
            INSERT INTO otp_message
                (phone, receiver, otp_message, message_pub, created_at, updated_at, revision, used, used_at)
            VALUES (:phone, :receiver, :message, :pub, :now, :now, :revision, :used, :used_at)
            ON CONFLICT (phone) DO UPDATE SET
                receiver = excluded.receiver,
                otp_message = excluded.otp_message,
                message_pub = excluded.message_pub,
                updated_at = excluded.updated_at,
                revision = excluded.revision,
                used = excluded.used,
                used_at = excluded.used_at
            """
        ),
        {
            "phone": phone,
            "receiver": receiver,
            "message": message,
            "pub": message_pub,
            "now": now,
            "revision": revision,
            "used": False,
            "used_at": None,
        },
    )
    db.session.commit()

    # Only normalize OTP for IVAC (word-based OTPs like "ONE_TWO_THREE" or spaced digits "2-5-7-0-0-7").
    # VFS already sends normalized digit OTPs, so skip normalization for VFS to avoid false matches.
    otp_digits = _extract_otp_for_pub(message, message_pub)

    if otp_digits:
        otp_broker.publish(
            {
                "otp": otp_digits,
                # `phone` is the subscription/dedupe key the WebSocket registry
                # matches on; `receiver` names the same line for the client, and is
                # spelled the same way on the HTTP payload so one field serves both.
                "phone": phone,
                "receiver": receiver,
                "last_updated": _format_bdt(now),
            }
        )

    return jsonify({"success": True, "message": "Message saved successfully"}), 201


def _prune_expired_otps():
    """Delete OTP rows past the retention window and return its UTC cutoff."""
    retention = _otp_retention_minutes()
    expiry_threshold = datetime.utcnow() - timedelta(minutes=retention)
    OTPMessage.query.filter(OTPMessage.updated_at < expiry_threshold).delete()
    db.session.commit()
    return expiry_threshold


@app.route("/api/messages", methods=["GET"])
@app.route("/api/messages/", methods=["GET"])
def api_list_messages():
    """List recent OTP rows so a bot can discover which phone actually received
    the SMS (the forwarder keys a row by the SIM that got it, which can differ
    from the phone the bot was told to poll). Used to fan out the wait.

    Returns {messages: [{phone, receiver, revision, last_updated, message_pub, used}]}. Optional
    ?message_pub=VFS|IVAC filters by publisher. Rows past the retention window
    are pruned first (same as the per-phone GET).
    """
    expiry_threshold = _prune_expired_otps()

    q = OTPMessage.query.filter(OTPMessage.updated_at >= expiry_threshold)
    wanted_pub = (
        request.args.get("pub")
        or request.args.get("message_pub")
        or request.args.get("messagePub")
        or ""
    ).strip().upper()
    if wanted_pub in ("VFS", "IVAC"):
        q = q.filter(OTPMessage.message_pub == wanted_pub)
    rows = q.order_by(OTPMessage.updated_at.desc()).limit(200).all()

    return jsonify({
        "messages": [
            {
                "phone": str(row.phone or ""),
                "receiver": str(getattr(row, "receiver", None) or row.phone or ""),
                "message_pub": str(row.message_pub or "").upper(),
                "revision": int(row.revision or 0),
                "last_updated": _format_bdt(row.updated_at),
                "used": bool(getattr(row, "used", False)),
            }
            for row in rows
        ],
    }), 200


# Dial codes understood when a caller hands us an international number. Longest
# prefix wins, so `+880…` and `019…` never collide and `+1…` cannot swallow a
# two-digit code.
PHONE_DIAL_CODES = (
    "880", "977", "971", "966", "94", "92", "91", "84", "66", "65", "63", "62",
    "60", "49", "44", "39", "371", "359", "1",
)


def phone_lookup_variants(value, dial_code=None):
    """Every stored form a phone number could plausibly have.

    The relay posts whatever canonical form the handset produced — BD `01…`,
    Indian `98…`, or `<countrycode><number>` — while the console and CLI give us
    either a national or an international number. Matching both directions means
    an operator or bot succeeds whether the country code was included or omitted.
    """
    raw = str(value or "").strip()
    digits = "".join(ch for ch in raw if ch.isdigit())
    out = []

    def add(candidate):
        candidate = str(candidate or "").strip()
        if candidate and candidate not in out:
            out.append(candidate)

    add(raw)
    add(digits)
    norm = normalize_bd_phone(raw)
    add(norm)

    if digits.startswith("00") and len(digits) > 8:
        digits = digits[2:]
        add(digits)

    explicit = str(dial_code or "").lstrip("+").strip()
    if explicit:
        codes = [explicit] + [c for c in PHONE_DIAL_CODES if c != explicit]
    else:
        codes = sorted(PHONE_DIAL_CODES, key=len, reverse=True)

    stripped_code = False
    for code in codes:
        if not code or not digits.startswith(code):
            continue
        rest = digits[len(code):]
        if not 6 <= len(rest) <= 12:
            continue
        add(rest)           # national form, as an Indian SIM reports it
        if rest.startswith("0"):
            add(rest[1:])
        else:
            add("0" + rest) # national form, as a BD SIM reports it
        add(code + rest)    # E.164 without the plus
        stripped_code = True
        break               # the longest applicable prefix wins

    if len(digits) == 11 and digits.startswith("0"):
        add(digits[1:])
    if len(digits) == 10:
        add("0" + digits)

    # When the caller passed a national number (without country code), also
    # match rows stored with the country dial prefix (e.g. 393401234567 or
    # 919876543210 when querying 3401234567 or 9876543210).
    if 6 <= len(digits) <= 11 and (not stripped_code or (explicit and not digits.startswith(explicit))):
        base_no_zero = digits[1:] if digits.startswith("0") else digits
        for code in codes:
            if not code:
                continue
            add(code + base_no_zero)
            if digits.startswith("0"):
                add(code + digits)

    return out


def _find_otp_row(phone, dial=None, *, expiry_threshold=None):
    """Find the most relevant active OTPMessage matching any lookup form of phone."""
    variants = phone_lookup_variants(phone, dial) or [str(phone or "")]
    q = OTPMessage.query.filter(OTPMessage.phone.in_(variants))
    if expiry_threshold is not None:
        q = q.filter(OTPMessage.updated_at >= expiry_threshold)
    matches = q.order_by(OTPMessage.updated_at.desc(), OTPMessage.id.desc()).all()
    norm = normalize_bd_phone(phone)
    exact_keys = {str(phone or "").strip(), norm} - {""}
    return next((m for m in matches if m.phone in exact_keys), matches[0] if matches else None)


def _flag_present(*values):
    """True when any supplied query value reads as an affirmative flag."""
    for value in values:
        if value is None:
            continue
        if str(value).strip().lower() in ("1", "true", "yes", "on", "y"):
            return True
    return False


def _peek_requested():
    """Report whether this read must leave the OTP row unconsumed.

    Consuming is the default: the row is the inbox, so the request that receives
    the code has taken it, and a later caller must not receive the same code as
    fresh. A caller that is only looking — the bot's baseline snapshot before it
    asks for a new code, its fan-out probes across candidate lines, an operator
    who wants to see the code without spending it — asks for `?peek=1` instead.
    """
    if _flag_present(
        request.args.get("peek"),
        request.args.get("no_consume"),
        request.args.get("noconsume"),
    ):
        return True
    consume = request.args.get("consume")
    return consume is not None and str(consume).strip().lower() in (
        "0",
        "false",
        "no",
        "off",
    )


def _mark_row_used(row):
    """Flip a row's used flag without moving last_updated or revision.

    Best effort by design: on the GET path the caller already holds the code, so a
    failed bookkeeping write must not turn a delivered OTP into an error response.
    """
    try:
        row.used = True
        if row.used_at is None:
            row.used_at = datetime.utcnow()
        db.session.commit()
        return True
    except SQLAlchemyError:
        db.session.rollback()
        logging.getLogger(__name__).exception(
            "Failed to mark the OTP row for %s as used", getattr(row, "phone", "?")
        )
        return False


@app.route("/api/messages/<phone>", methods=["GET"], strict_slashes=False)
def api_get_messages(phone):
    expiry_threshold = _prune_expired_otps()
    row = _find_otp_row(phone, request.args.get("dial"), expiry_threshold=expiry_threshold)

    if row is None:
        return jsonify({}), 200

    # Freshness cursor. A caller that passes the `revision` it saw on a previous
    # poll is telling us "only give me an OTP that arrived after this one". The
    # row is reused per phone, so its id never moves and last_updated alone
    # cannot distinguish a genuinely new SMS from a stale row still inside the
    # retention window. Without this a bot resuming after a pause immediately
    # consumes an OTP that was already used minutes ago.
    try:
        since_revision = int(request.args.get("revision", ""))
    except (TypeError, ValueError):
        since_revision = None
    if since_revision is not None and int(row.revision or 0) <= since_revision:
        return jsonify({}), 200

    # Optional publisher filter. Supports ?pub=, ?message_pub=, and ?messagePub=.
    # Omitted keeps the historical "latest row" behaviour so existing clients
    # are unaffected.
    wanted_pub = (
        request.args.get("pub")
        or request.args.get("message_pub")
        or request.args.get("messagePub")
        or ""
    ).strip().upper()
    stored_pub = (row.message_pub or "").strip().upper()
    if wanted_pub in ("VFS", "IVAC") and stored_pub != wanted_pub:
        return jsonify({}), 200

    digits = _extract_otp_for_pub(row.otp_message, stored_pub)

    if not digits:
        return jsonify({}), 200

    payload = {
        "message": digits,
        # The line the SMS actually landed on. It can differ from the number this
        # request asked for: lookups match country-code variants, and the fan-out
        # discovery path hands back lines the caller never polled. Without it a
        # client can only name the number it guessed, not the one that received
        # the code.
        "receiver": str(getattr(row, "receiver", None) or row.phone or ""),
        "last_updated": _format_bdt(row.updated_at),
        "message_pub": stored_pub,
        # Monotonic arrival counter. Callers should pass this back as
        # ?revision= on their next poll to avoid re-reading a used OTP.
        "revision": int(row.revision or 0),
        # Read before consuming, so the request that receives the code is told it
        # was fresh and every later request is told it was already taken.
        "used": bool(getattr(row, "used", False)),
    }

    # Serving the code consumes it unless the caller asked to peek. A caller that
    # wants to read without spending the code must say `?peek=1`.
    if not _peek_requested():
        _mark_row_used(row)

    return jsonify(payload), 200


@app.route("/api/messages/<phone>/used", methods=["POST"], strict_slashes=False)
@app.route("/api/messages/<phone>/mark-used", methods=["POST"], strict_slashes=False)
def api_mark_message_used(phone):
    """Mark the active OTP row for `phone` as used without overwriting last_updated or revision."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        data = {}

    expiry_threshold = _prune_expired_otps()
    dial = data.get("dial") or request.args.get("dial")
    row = _find_otp_row(phone, dial, expiry_threshold=expiry_threshold)
    if row is None:
        return jsonify({"success": True, "updated": False, "used": False}), 200

    wanted_pub = (
        data.get("pub")
        or data.get("message_pub")
        or data.get("messagePub")
        or request.args.get("pub")
        or request.args.get("message_pub")
        or ""
    ).strip().upper()
    stored_pub = (row.message_pub or "").strip().upper()
    if wanted_pub in ("VFS", "IVAC") and stored_pub != wanted_pub:
        return jsonify(
            {
                "success": True,
                "updated": False,
                "used": bool(getattr(row, "used", False)),
                "reason": "publisher_mismatch",
            }
        ), 200

    # Guard against marking a brand-new SMS that arrived right before this POST.
    raw_rev = data.get("revision")
    if raw_rev is not None and str(raw_rev).strip() != "":
        try:
            expected_rev = int(raw_rev)
        except (TypeError, ValueError):
            expected_rev = None
        if expected_rev is not None and int(row.revision or 0) != expected_rev:
            return jsonify(
                {
                    "success": True,
                    "updated": False,
                    "used": bool(getattr(row, "used", False)),
                    "revision": int(row.revision or 0),
                    "reason": "revision_mismatch",
                }
            ), 200

    expected_msg = str(data.get("message") or data.get("otp") or "").strip()
    if expected_msg:
        current_digits = _extract_otp_for_pub(row.otp_message, stored_pub)
        if current_digits != expected_msg:
            return jsonify(
                {
                    "success": True,
                    "updated": False,
                    "used": bool(getattr(row, "used", False)),
                    "revision": int(row.revision or 0),
                    "reason": "message_mismatch",
                }
            ), 200

    marked = _mark_row_used(row)

    return jsonify(
        {
            "success": True,
            "updated": marked,
            "used": bool(getattr(row, "used", False)),
            "phone": str(row.phone or ""),
            "revision": int(row.revision or 0),
            "last_updated": _format_bdt(row.updated_at),
        }
    ), 200


# ── WebSocket ──────────────────────────────────────────────────


@sock.route("/ws/otp")
def ws_otp(ws):
    token = (request.args.get("token") or request.headers.get("X-WS-Token") or "").strip()
    if not token:
        ws.close(4001, "Unauthorized")
        return

    user = DeviceUser.query.filter_by(ws_token=token).first()
    global_token = app.config.get("WS_AUTH_TOKEN")
    if user:
        if user.is_expired:
            user.is_active = False
            db.session.commit()
            ws.close(4003, "Expired")
            return
        if not user.is_active:
            ws.close(4003, "Inactive")
            return

        _serve_ws_connection(ws, user.id)
        return

    if global_token and token == global_token:
        _serve_ws_connection(ws, None)
        return

    ws.close(4001, "Unauthorized")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
