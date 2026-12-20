"""Standalone rehearsal app with a private ephemeral database and UDP simulator."""
import logging
import os
import tempfile
from pathlib import Path

from flask import abort, jsonify, render_template, request

from app import create_app
from extensions import db
from models import Church, Minister, SecondaryMessage
from utils.atem_simulator import RehearsalSwitcher, Simulator


def rehearsal_app(peer):
    app = create_app()
    app.config['ATEM_DEMO'] = True
    app.extensions['atem'] = RehearsalSwitcher(peer)
    with app.app_context():
        minister = Minister(name='Guest speaker', title='Sunday service')
        minister.secondary_messages.append(SecondaryMessage(text='Welcome to our service'))
        db.session.add_all([Church(name='Rehearsal'), minister])
        db.session.commit()

    @app.get('/simulator')
    def simulator():
        return render_template('simulator.html', names=peer.names)

    @app.route('/simulator/state', methods=['POST', 'GET'])
    def state():
        if request.method == 'POST':
            if not request.is_json or request.headers.get('X-Simulator') != '1':
                abort(403)
            if not peer.press(request.json.get('action'), request.json.get('value')):
                return jsonify(peer.state()), 409
        return jsonify(peer.state())

    return app


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as folder:
        os.environ['DATABASE_URL'] = 'sqlite:///' + (Path(folder) / 'demo.db').as_posix()
        peer = Simulator()
        app = rehearsal_app(peer)
        logging.getLogger('werkzeug').setLevel(logging.WARNING)
        print('Rehearsal   http://127.0.0.1:5056/simulator')
        try:
            app.run(host='127.0.0.1', port=5056, threaded=True)
        finally:
            app.extensions['atem'].close()
            peer.close()
            with app.app_context():
                db.engine.dispose()
