import json
import os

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
    if server_mode() == 'Hosted':
        if request.endpoint == 'atem.state':
            return jsonify(server='Hosted', connected=False, status='Local only')
        return jsonify(error='Camera control is available on the church PC only.'), 403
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


def camera_settings():
    rows = dict(db.session.query(Settings.key, Settings.value).filter(
        Settings.key.in_(['atem_seconds', 'atem_labels'])).all())
    return dict(timings=json.loads(rows.get('atem_seconds', '[30,6,6,0]')),
                labels=json.loads(rows['atem_labels']) if 'atem_labels' in rows else
                ['Camera 1', 'Camera 2', 'Camera 3', 'Lyrics'])


def server_mode():
    override = os.getenv('ATEM_SERVER_MODE', '').lower()
    if override in ('local', 'hosted'):
        return override.title()
    if (current_app.config.get('ATEM_HOSTED')
            or request.host.split(':')[0].lower().rstrip('.') == 'overlay.chriscochurchthika.org'
            or 'PASSENGER_APP_ROOT' in os.environ):
        return 'Hosted'
    if any(os.getenv(key) for key in ('RENDER_SERVICE_ID', 'RAILWAY_PROJECT_ID',
                                      'DYNO', 'K_SERVICE', 'FLY_APP_NAME', 'WEBSITE_SITE_NAME')):
        return 'Hosted'
    return 'Local' if current_app.config.get('ATEM_LOCAL') else 'Unknown'


def present(state, settings=None):
    state.update(settings or camera_settings(), server=server_mode())
    return jsonify(state)


@atem_bp.get('/state')
@no_cache
def state():
    return present(configured().state())


@atem_bp.post('/timings')
def save_timings():
    if not (current_user.is_authenticated and current_user.is_admin):
        return jsonify(error='Admin access required.'), 403
    values = request.json.get('seconds')
    if (not isinstance(values, list) or len(values) != 4
            or not all(type(v) is int and 0 <= v <= 3600 for v in values)
            or sum(bool(v) for v in values) < 2):
        return jsonify(error='Enable at least two cameras. Use whole seconds from 0 to 3600.'), 400
    labels = request.json.get('labels', camera_settings()['labels'])
    if (not isinstance(labels, list) or len(labels) != 4
            or not all(isinstance(v, str) and 1 <= len(v.strip()) <= 24 for v in labels)):
        return jsonify(error='Enter four input names, each 1 to 24 characters.'), 400
    labels = [v.strip() for v in labels]
    for key, items in [('atem_seconds', values), ('atem_labels', labels)]:
        row = Settings.query.filter_by(key=key).first() or Settings(key=key)
        row.value = json.dumps(items, ensure_ascii=False)
        db.session.add(row)
    db.session.commit()
    return jsonify(timings=values, labels=labels)


@atem_bp.post('/command')
def command():
    settings = camera_settings()
    result, status = configured().command(request.json, settings['timings'])
    return (present(result, settings) if status < 300 else jsonify(result)), status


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
    return present(configured().state())


@atem_bp.post('/discover')
@admin_required
def find_devices():
    try:
        return jsonify(devices=discover())
    except (ImportError, OSError, RuntimeError):
        current_app.logger.exception('Blackmagic discovery unavailable')
        return jsonify(error='Discovery unavailable. Enter the Ethernet IP manually.'), 503
