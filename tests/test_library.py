import os
import tempfile
import unittest
from unittest.mock import patch

from app import create_app
from blueprints.library import Library, SOURCE
from extensions import db
from models import Minister, SecondaryMessage, Sermon


class Response:
    def __init__(self, result):
        self.status_code = result.status_code
        self.content = result.data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def iter_content(self, size):
        yield self.content


class SyncTest(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, DATABASE_URL='sqlite:///:memory:', ATEM_SERVER_MODE='')
        env.start()
        self.addCleanup(env.stop)
        self.cloud, self.pc = create_app(), create_app()
        for app in (self.cloud, self.pc):
            folder = tempfile.TemporaryDirectory()
            self.addCleanup(folder.cleanup)
            app.instance_path = folder.name
            app.testing = True
        self.cloud.config['ATEM_HOSTED'] = True
        self.pc.config['ATEM_LOCAL'] = True
        self.pc.extensions['library'] = Library()
        self.online = self.cloud.test_client()
        self.local = self.pc.test_client()
        self.headers = {'X-Library':'1'}
        with self.online.session_transaction() as session:
            session['_user_id'] = '1'
        self.key = self.online.post('/library/key', json={}, headers=self.headers).json['key']

    def pull(self, **body):
        def request(url, headers, **kw):
            self.assertEqual(url, SOURCE)
            self.assertFalse(kw['allow_redirects'])
            return Response(self.online.get('/library/export', headers=headers))
        with patch('blueprints.library.requests.get', side_effect=request):
            return self.local.post('/library/sync', json=body, headers=self.headers)

    def test_hosted_controls_and_access(self):
        self.assertNotEqual(self.cloud.test_client().post('/library/key', json={}, headers=self.headers).status_code, 200)
        self.assertEqual(self.online.get('/library/export').status_code, 403)
        self.assertEqual(self.online.post('/api/atem/command',json={},headers={'X-ATEM-Control':'1'}).status_code,403)
        self.assertEqual(self.online.post('/api/atem/discover',json={},headers={'X-ATEM-Control':'1'}).status_code,403)
        self.assertEqual(self.local.get('/library/setup', environ_base={'REMOTE_ADDR':'192.168.1.25'}).status_code,403)
        self.assertEqual(self.local.get('/library/setup').status_code,200)
        self.assertIn(b'Camera controls are on',self.local.get('/user/',base_url='https://overlay.chriscochurchthika.org').data)
        self.assertIn(b'Camera controls are on',self.online.get('/user/').data)
        self.assertNotIn(b'id="rotate"', self.online.get('/user/').data)
        admin=self.online.get('/admin/settings').data
        self.assertNotIn(b'atem-address',admin)
        self.assertIn(b'Generate pairing key',admin)
        self.assertIn(b'id="rotate"',self.local.get('/user/').data)

    def test_round_trip(self):
        with self.cloud.app_context():
            m = Minister(name='Jane',title='Pastor')
            m.secondary_messages.append(SecondaryMessage(text='Welcome',display_duration=7))
            db.session.add_all([m,Sermon(title='Hope',minister_name='Jane',bible_verse='John 1')])
            db.session.commit()
        with self.pc.app_context():
            db.session.add(Minister(name='Local'))
            db.session.commit()
        self.assertEqual(self.pull(key=self.key).status_code,200)
        self.assertEqual(self.pull().status_code,200)
        info = self.local.get('/library/status').json
        self.assertEqual(len(info['ministers']),1)
        self.assertEqual(self.local.get('/api/ministers').json[0]['name'],'Local')
        self.assertEqual(self.local.get('/api/overlay/state').json['mode'],'hidden')
        old=info['ministers'][0]['id']
        def show(kind, item):
            return self.local.post('/api/overlay/update',json={'mode':kind,kind+'_id':item})
        state=show('minister',old).json['state']
        self.assertEqual(state['minister']['secondary_messages'][0]['text'],'Welcome')
        with self.cloud.app_context():
            Minister.query.one().name='Updated'
            db.session.commit()
        self.assertEqual(self.pull().status_code,200)
        self.assertEqual(self.local.get('/api/overlay/state').json['minister']['name'],'Jane')
        self.assertEqual(show('minister',old).status_code,409)
        self.assertEqual(self.local.get('/library/status').json['ministers'][0]['name'],'Updated')
        with self.pc.app_context():
            library=self.pc.extensions['library']=Library()
            library.load()
            with patch('blueprints.library.requests.get',side_effect=OSError):
                self.assertFalse(library.sync())
        self.assertEqual(show('sermon',info['sermons'][0]['id']).json['state']['sermon']['title'],'Hope')
        with self.cloud.app_context():
            db.session.delete(Minister.query.one())
            db.session.commit()
        self.assertTrue(self.pull().json['ok'])
        self.assertFalse(self.local.get('/library/status').json['ministers'])
        self.online.post('/library/key',json={'revoke':True},headers=self.headers)
        self.assertEqual(self.pull().status_code,503)
        self.assertEqual(self.local.get('/library/status').json['sermons'][0]['title'],'Hope')
