"""One-way, read-only church library. Live state and hardware never cross servers."""
import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
import time
from pathlib import Path

import requests
from flask import Blueprint, abort, current_app, jsonify, render_template, request

from blueprints.atem import server_mode
from models import Minister, Sermon
from utils.helpers import admin_required, login_optional, no_cache

library_bp = Blueprint('library', __name__)
SOURCE = 'https://overlay.chriscochurchthika.org/library/export'
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')
LIMIT = 8 * 1024 * 1024


def location(name):
    return Path(current_app.instance_path) / ('library.' + name)


def store(name, text):
    path = location(name)
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, encoding='utf-8',
                                     delete=False, prefix='library.') as f:
        f.write(text)
    try:
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def local_console():
    return (server_mode() == 'Local' and request.remote_addr in ('127.0.0.1', '::1')
            and request.host.split(':')[0] in ('127.0.0.1', 'localhost'))


@library_bp.before_request
def check_origin():
    if request.method == 'POST' and (not request.is_json or request.headers.get('X-Library') != '1'):
        abort(403)


@library_bp.post('/key')
@admin_required
@no_cache
def issue_key():
    if server_mode() != 'Hosted':
        abort(404)
    if not isinstance(request.json, dict):
        abort(400)
    if request.json.get('revoke'):
        location('digest').unlink(missing_ok=True)
        return jsonify(revoked=True)
    key = secrets.token_urlsafe(32)
    store('digest', digest(key))
    return jsonify(key=key)


@library_bp.get('/export')
@no_cache
def export():
    if server_mode() != 'Hosted':
        abort(404)
    key = request.headers.get('X-Library-Key', '')
    path = location('digest')
    if not TOKEN.fullmatch(key) or not path.is_file() or not secrets.compare_digest(
            path.read_text(encoding='utf-8'), digest(key)):
        return jsonify(error='Invalid library key'), 403
    ministers = Minister.query.order_by(Minister.name, Minister.id).all()
    sermons = Sermon.query.order_by(Sermon.date.desc(), Sermon.id.desc()).all()
    return jsonify(schema=1,
        ministers=[dict(id=m.id, name=m.name, title=m.title,
                        secondary_messages=[msg.to_dict() for msg in m.secondary_messages])
                   for m in ministers],
        sermons=[dict(id=s.id, title=s.title, minister_name=s.minister_name,
                      bible_verse=s.bible_verse) for s in sermons])


def validated(data):
    if not isinstance(data, dict) or data.get('schema') != 1:
        raise ValueError('Unexpected library format')
    result = {}
    for group, fields in [('ministers', ('name','title')), ('sermons', ('title','minister_name','bible_verse'))]:
        if not isinstance(data.get(group), list):
            raise ValueError('Missing collection')
        result[group] = []
        seen = set()
        for source in data[group]:
            if not isinstance(source, dict) or type(source.get('id')) is not int or source['id'] in seen:
                raise ValueError('Invalid library ID')
            seen.add(source['id'])
            item = {k: source[k] for k in fields}
            if not item[fields[0]] or any(x is not None and not isinstance(x, str) for x in item.values()):
                raise ValueError('Invalid content')
            if group == 'ministers':
                messages = source['secondary_messages']
                if not isinstance(messages, list):
                    raise ValueError('Invalid ticker list')
                item['secondary_messages'] = []
                for msg in messages:
                    if not isinstance(msg, dict) or not isinstance(msg.get('text'), str):
                        raise ValueError('Invalid ticker')
                    item['secondary_messages'].append({k: msg.get(k) for k in (
                        'id','minister_id','text','sort_order','display_duration','enter_animation','exit_animation')})
            # A changed item gets a new ID so an old staged selection cannot air new text.
            item['id'] = 'cloud_' + digest(json.dumps([group,source['id'],item], sort_keys=True))
            result[group].append(item)
    return result


def download(key):
    with requests.get(SOURCE, headers={'X-Library-Key':key}, timeout=(4,12),
                      allow_redirects=False, stream=True) as response:
        if response.status_code in (401,403):
            raise PermissionError('Key rejected')
        if response.status_code != 200:
            raise ValueError('Check hosted app')
        buf = bytearray()
        for chunk in response.iter_content(65536):
            buf.extend(chunk)
            if len(buf) > LIMIT:
                raise ValueError('Library too large')
    return validated(json.loads(buf))


class Library:
    def __init__(self):
        self.lock = threading.Lock()
        self.status = 'Not connected'
        self.items = None
        self.checked = None

    def load(self):
        if location('cache').exists():
            try:
                cached = json.loads(location('cache').read_text(encoding='utf-8'))
                self.items = cached['items']
                self.checked = cached['checked']
                self.status = 'Using saved copy'
            except (OSError, ValueError, KeyError):
                self.status = 'Cache unavailable'

    def sync(self, new_key=None):
        if not self.lock.acquire(blocking=False):
            return False
        try:
            key = new_key or location('key').read_text(encoding='utf-8').strip()
            if not TOKEN.fullmatch(key):
                raise PermissionError()
            items = download(key)
            checked = int(time.time())
            if new_key:
                store('key', key)
            store('cache', json.dumps(dict(items=items, checked=checked)))
            self.items, self.checked, self.status = items, checked, 'Synced'
            return True
        except PermissionError:
            self.status = 'Key rejected. Check the pairing key.'
        except (OSError, ValueError, KeyError, TypeError):
            self.status = 'Sync unavailable'
        finally:
            self.lock.release()
        return False


def start_sync(app):
    if app.config.get('ATEM_HOSTED') or os.getenv('ATEM_SERVER_MODE', '').lower() == 'hosted':
        return
    library = app.extensions['library'] = Library()
    with app.app_context():
        library.load()

    def poll():
        while True:
            with app.app_context():
                if location('key').is_file():
                    try:
                        library.sync()
                    except Exception:
                        app.logger.error('Library refresh failed')
            time.sleep(60)
    threading.Thread(target=poll, name='church-library', daemon=True).start()


def find_item(mode, item_id):
    library = current_app.extensions.get('library')
    if library and library.items:
        return next((x for x in library.items[mode+'s'] if x['id'] == item_id), None)


@library_bp.get('/setup')
@no_cache
def setup():
    if not local_console():
        abort(403)
    return render_template('library_setup.html')


@library_bp.post('/sync')
@no_cache
def sync():
    if not local_console():
        abort(403)
    library = current_app.extensions['library']
    if not isinstance(request.json, dict):
        abort(400)
    key = request.json.get('key')
    if key is not None and (not isinstance(key,str) or not TOKEN.fullmatch(key)):
        return jsonify(error='Paste the full key from online Admin.'), 400
    if not library.sync(key):
        return jsonify(error='Could not sync. Check the key, internet and hosted app, then retry.'), 503
    return jsonify(ok=True)


@library_bp.get('/status')
@login_optional
@no_cache
def status():
    library = current_app.extensions.get('library')
    if not library or server_mode() == 'Hosted':
        return jsonify(enabled=False)
    items = library.items or {}
    return jsonify(enabled=True, console=local_console(), status=library.status,
                   checked=library.checked, ministers=[{k:v for k,v in m.items() if k != 'secondary_messages'}
                                                     for m in items.get('ministers', [])],
                   sermons=items.get('sermons', []))
