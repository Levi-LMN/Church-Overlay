"""Windows church PC launcher. Only this local console can change the hardware address."""
import json
import os
import secrets
import socket
import sys
import webbrowser
from pathlib import Path

import ifaddr
import qrcode
from flask import abort, render_template, request
from qrcode.image.svg import SvgPathImage
from waitress import create_server

from app import create_app
from extensions import db
from models import Settings
from utils.atem import discover, local_address

ROOT = Path(__file__).resolve().parent


def addresses():
    def priority(pair):
        name, ip = pair
        return (any(x in name.lower() for x in ('vmware','virtual','loopback','vpn','hyper-v')),
                ip.startswith('169.254.'), name)
    return sorted(((a.nice_name, addr.ip) for a in ifaddr.get_adapters()
                   for addr in a.ips if addr.is_IPv4 and local_address(addr.ip)), key=priority)


def phone_links(port):
    for name, ip in addresses():
        if ip.startswith('169.254.'):
            continue
        url = f'http://{ip}:{port}/user/#cameras'
        qr = qrcode.make(url, image_factory=SvgPathImage)
        yield name, url, qr.to_string().decode('utf-8')


def input_settings():
    from blueprints.atem import camera_settings
    values = camera_settings()
    labels, times = values['labels'], values['timings']
    print('Press Enter to keep each value. Use 0 seconds for manual switching only.')
    for i in range(4):
        while True:
            name = input(f'Input {i+1} name [{labels[i]}]: ').strip()
            if len(name) <= 24:
                labels[i] = name or labels[i]
                break
            print('Use up to 24 characters.')
        while True:
            seconds = input(f'Seconds on air [{times[i]}]: ').strip()
            if not seconds:
                break
            if seconds.isdecimal() and len(seconds) <= 4 and int(seconds) <= 3600:
                times[i] = int(seconds)
                break
            print('Use whole seconds from 0 to 3600.')
    if sum(bool(t) for t in times) < 2:
        print('At least two inputs need time. No changes saved.')
        return
    for key, value in [('atem_seconds',times), ('atem_labels',labels)]:
        row = Settings.query.filter_by(key=key).first() or Settings(key=key)
        row.value = json.dumps(value, ensure_ascii=False)
        db.session.add(row)
    db.session.commit()
    print('Saved input settings.')


def configure():
    row = Settings.query.filter_by(key='atem_ip').first()
    if row and local_address(row.value) and '--setup' not in sys.argv:
        print('Saved ATEM address:', row.value)
        return
    print('Looking for the ATEM on this network...')
    try:
        devices = discover()
    except Exception as exc:
        print('Discovery unavailable:', type(exc).__name__)
        devices = []
    for i, device in enumerate(devices, 1):
        print(f"{i}. {device['name']}  {device['ip']}")
    while True:
        choice = input('Enter device number or ATEM IP. Press Enter to keep existing settings: ').strip()
        if not choice:
            return
        if choice.isdecimal() and 1 <= int(choice) <= len(devices):
            choice = devices[int(choice)-1]['ip']
        if local_address(choice):
            row = row or Settings(key='atem_ip')
            row.value = choice
            db.session.add(row)
            db.session.commit()
            return
        print('Use the Ethernet IPv4 address from Blackmagic ATEM Setup.')


def make_app(port):
    instance = ROOT / 'instance'
    instance.mkdir(exist_ok=True)
    key = instance / 'server.key'
    if not key.exists():
        key.write_text(secrets.token_hex(32), encoding='ascii')
    os.environ['SECRET_KEY'] = key.read_text(encoding='ascii').strip()
    os.environ['DATABASE_URL'] = 'sqlite:///' + (instance / 'obs_overlay.db').as_posix()
    os.environ['ATEM_SERVER_MODE'] = 'local'
    app = create_app(env_file=ROOT / '.env')
    app.config['SESSION_COOKIE_NAME'] = 'church_pc_session'

    @app.get('/connect-phone')
    def connect_phone():
        if request.remote_addr != '127.0.0.1':
            abort(403)
        return render_template('connect_phone.html', links=list(phone_links(port)))

    return app


if __name__ == '__main__':
    os.chdir(ROOT)
    port = 5000
    with socket.socket() as check:
        if check.connect_ex(('127.0.0.1', port)) == 0:
            sys.exit('Port 5000 is already in use. Close the previous server before starting again.')
    app = make_app(port)
    with app.app_context():
        if '--inputs' in sys.argv:
            input_settings()
        configure()
    from blueprints.library import start_sync
    start_sync(app)
    server = create_server(app, host='0.0.0.0', port=port, threads=12)
    home = f'http://127.0.0.1:{port}/connect-phone'
    print('Open', home)
    print('Keep this window open during the service. Press Ctrl+C to stop.')
    webbrowser.open(home)
    server.run()
