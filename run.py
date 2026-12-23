"""Start the production server with one shared ATEM connection."""

import argparse
import socket

from app import create_app
from utils.atem import local_address

app = create_app()

if __name__ != '__main__':
    app.config['ATEM_HOSTED'] = True
else:
    from waitress import serve
    app.config['ATEM_LOCAL'] = True
    parser = argparse.ArgumentParser(description='Start the church production panel on the local network.')
    parser.add_argument('--atem-ip', help='Save a switcher address locally when admin sign-in is unavailable')
    args = parser.parse_args()
    if args.atem_ip:
        if not local_address(args.atem_ip):
            parser.error('Use the private Ethernet IPv4 address from ATEM Setup.')
        from models import Settings
        from extensions import db
        with app.app_context():
            setting = Settings.query.filter_by(key='atem_ip').first() or Settings(key='atem_ip')
            setting.value = args.atem_ip
            db.session.add(setting)
            db.session.commit()
    print('Admin setup on this PC  http://127.0.0.1:5000/admin/settings#atem-setup')
    try:
        for ip in sorted(set(socket.gethostbyname_ex(socket.gethostname())[2])):
            if local_address(ip):
                print(f'Phone panel  http://{ip}:5000/user/#cameras')
    except OSError:
        print('Run ipconfig to find the IPv4 address of this PC.')
    from blueprints.library import start_sync
    start_sync(app)
    serve(app, host='0.0.0.0', port=5000, threads=12)
