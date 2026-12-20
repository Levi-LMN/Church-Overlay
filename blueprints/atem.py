import json

from flask import Blueprint, current_app, jsonify, request
from flask_login import current_user

from extensions import db
from models import Settings
from utils.atem import discover, local_address
from utils.helpers import admin_required, auth_required, no_cache

atem_bp = Blueprint('atem', __name__)


@atem_bp.before_request
def check_access():
    if auth_required() and not current_user.is_authenticated:
        return jsonify(error='Sign in to control cameras.'), 401
    if request.method == 'POST':
        # Only same-origin JSON from the control panel. No cross-origin preflights.
        if (not request.is_json or request.headers.get('X-ATEM-Control') != '1'
                or request.headers.get('Origin', request.host_url.rstrip('/')) != request.host_url.rstrip('/')):
            return jsonify(error='Invalid camera request.'), 403
        if not isinstance(request.get_json(silent=True), dict):
            return jsonify(error='Invalid camera request.'), 400


def switcher():
    return current_app.extensions['atem']


def configured():
    setting = Settings.query.filter_by(key='atem_ip').first()
    ip = setting.value if setting else ''
    device = switcher()
    device.configure(ip if local_address(ip) else '')
    return device


@atem_bp.get('/state')
@no_cache
def state():
    return jsonify(**configured().state(), timings=timings())


def timings():
    row = Settings.query.filter_by(key='atem_seconds').first()
    return json.loads(row.value) if row else [30, 6, 6, 0]


@atem_bp.post('/timings')
def save_timings():
    if not current_app.config.get('ATEM_DEMO') and not (current_user.is_authenticated and current_user.is_admin):
        return jsonify(error='Admin access required.'), 403
    values = request.json.get('seconds')
    if (not isinstance(values, list) or len(values) != 4
            or not all(type(v) is int and 0 <= v <= 3600 for v in values)
            or sum(bool(v) for v in values) < 2):
        return jsonify(error='Enable at least two cameras. Use whole seconds from 0 to 3600.'), 400
    row = Settings.query.filter_by(key='atem_seconds').first() or Settings(key='atem_seconds')
    row.value = json.dumps(values)
    db.session.add(row)
    db.session.commit()
    return jsonify(timings=values)


@atem_bp.post('/command')
def command():
    result, status = configured().command(request.json, timings() if request.json.get("action") == "rotate" else None)
    return jsonify(result), status


@atem_bp.post('/setup')
@admin_required
def setup():
    ip = request.json.get('ip')
    if not isinstance(ip, str) or (ip and not local_address(ip)):
        return jsonify(error='Enter a private IPv4 address on the switcher network.'), 400
    setting = Settings.query.filter_by(key='atem_ip').first() or Settings(key='atem_ip')
    setting.value = ip
    db.session.add(setting)
    db.session.commit()
    return jsonify(configured().state())


@atem_bp.post('/discover')
@admin_required
def find_devices():
    try:
        return jsonify(devices=discover())
    except (ImportError, OSError, RuntimeError):
        current_app.logger.exception('Blackmagic discovery unavailable')
        return jsonify(error='Discovery unavailable. Enter the Ethernet IP manually.'), 503
