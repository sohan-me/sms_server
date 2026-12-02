from datetime import datetime, timedelta, timezone
import secrets

from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()

# OTP inbox is IVAC-only; column kept for DB compatibility.
DEFAULT_MESSAGE_PUB = "IVAC"

# The relay network lives in Bangladesh: every timestamp the server hands out is
# rendered in Asia/Dhaka, never in the UTC the columns are stored in.
BD_TZ = timezone(timedelta(hours=6), "Asia/Dhaka")


def format_bdt(value):
    """Render a naive-UTC column value as an explicit Dhaka (UTC+6) ISO string."""
    if not value:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(BD_TZ).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+06:00"


def generate_ws_token():
    """Unique per-user WebSocket auth token."""
    return secrets.token_urlsafe(32)


class AdminUser(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class DeviceUser(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    mac_address = db.Column(db.String(50), nullable=False)
    motherboard_serial = db.Column(db.String(100), nullable=False)
    machine_guid = db.Column(db.String(100), nullable=False)
    bios_serial = db.Column(db.String(100), nullable=False)
    ws_token = db.Column(db.String(64), unique=True, nullable=True)
    is_active = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=True)

    @property
    def is_expired(self):
        if not self.expires_at:
            return False
        return self.expires_at <= datetime.utcnow()

    def ensure_ws_token(self):
        if not self.ws_token:
            self.ws_token = generate_ws_token()
        return self.ws_token

    def rotate_ws_token(self):
        self.ws_token = generate_ws_token()
        return self.ws_token

    def to_dict(self, include_ws_token=False):
        data = {
            "id": self.id,
            "name": self.name,
            "is_active": self.is_active,
            "mac_address": self.mac_address,
            "motherboard_serial": self.motherboard_serial,
            "machine_guid": self.machine_guid,
            "bios_serial": self.bios_serial,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }
        if include_ws_token:
            data["ws_token"] = self.ws_token
        return data


class OTPMessage(db.Model):
    # One row per phone: a new OTP for a known number overwrites the
    # existing row instead of appending a second one.
    id = db.Column(db.Integer, primary_key=True)
    phone = db.Column(db.String(20), nullable=False, unique=True)
    # The line that actually received the SMS, as the Android forwarder labels it
    # (its own parameter is `receiverPhone`). `phone` is the ingest key that keeps
    # one row per line, so the two are usually identical — but a caller may look a
    # number up by a country-code variant, and the fan-out discovery path can hand
    # back a line the caller never polled. Without this column a client could not
    # name the number an OTP arrived on, only the number it happened to ask for.
    receiver = db.Column(db.String(20), nullable=True)
    otp_message = db.Column(db.String(200), nullable=False)
    message_pub = db.Column(
        db.String(16),
        nullable=False,
        default=DEFAULT_MESSAGE_PUB,
    )
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)
    # A new OTP reuses the row, so the id never moves. The delivery
    # poller follows this counter to see every arrival.
    revision = db.Column(db.BigInteger, nullable=False, default=0)
    used = db.Column(db.Boolean, nullable=False, default=False)
    used_at = db.Column(db.DateTime, nullable=True)


class OTPRevision(db.Model):
    """Single-row monotonic counter over OTP arrivals."""

    __tablename__ = "otp_revision"

    id = db.Column(db.Integer, primary_key=True)
    value = db.Column(db.BigInteger, nullable=False, default=0)


class DevicePing(db.Model):
    """Heartbeat ping record from SMS relay devices / SIM cards."""

    __tablename__ = "device_ping"

    id = db.Column(db.Integer, primary_key=True)
    phone = db.Column(db.String(20), nullable=False, unique=True)
    slot = db.Column(db.Integer, nullable=True)
    interval_minutes = db.Column(db.Integer, nullable=False, default=15)
    status = db.Column(db.String(50), nullable=False, default="online")
    message = db.Column(db.String(200), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "phone": self.phone,
            "slot": self.slot,
            "interval_minutes": self.interval_minutes,
            "status": self.status,
            "message": self.message,
            "created_at": format_bdt(self.created_at),
            "updated_at": format_bdt(self.updated_at),
        }

