import os
import socket
import struct
import time
import unittest
from unittest.mock import patch

from app import create_app
from utils.atem import Switcher, new_device


def block(name, payload):
    return struct.pack('!H2x4s', len(payload) + 8, name) + payload


def buses(program, preview, style=0, moving=False):
    return (block(b'PrgI', bytes([0, 0, 0, program]))
            + block(b'PrvI', bytes([0, 0, 0, preview, 0, 0, 0, 0]))
            + block(b'TrSS', bytes([0, style, 1, style, 1, 0, 0, 0]))
            + block(b'TrPs', bytes([0, int(moving), 0, 0, 0, 0, 0, 0])))


class LoopbackTest(unittest.TestCase):
    """Drive the real ATEM library with a loopback peer, never a production switcher."""
    def setUp(self):
        self.peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(self.peer.close)
        self.peer.bind(('127.0.0.1', 0))
        self.peer.settimeout(5)
        dev = new_device()
        port = patch.object(dev._udp.atem, 'UDPPort', self.peer.getsockname()[1])
        port.start()
        self.addCleanup(port.stop)
        self.switcher = Switcher(lambda: dev)
        self.addCleanup(self.switcher.close)
        self.switcher.configure('127.0.0.1')
        self.handshake()

    def send(self, number, payload=b'', flags=1):
        header = struct.pack('!HH6xH', flags << 11 | (len(payload) + 12), 17, number)
        self.peer.sendto(header + payload, self.client)

    def handshake(self):
        while True:
            data, self.client = self.peer.recvfrom(1024)
            if data[0] == 16:
                break
        self.send(0, bytes([2, 0, 0, 1, 0, 0, 0, 0]), 2)
        self.peer.recvfrom(1024)
        self.send(1, buses(1, 2))
        self.send(2)
        self.wait_for(connected=True, program=1, preview=2, style=0)

    def wait_for(self, **wanted):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            state = self.switcher.state()
            if all(state.get(k) == v for k, v in wanted.items()):
                return state
            time.sleep(.01)
        self.fail(f'Expected {wanted}, received {self.switcher.state()}')

    def test_buttons_and_confirmation(self):
        command = self.switcher.command
        stale = self.switcher.state()['revision']
        self.send(3, buses(3, 4, 2))
        state = self.wait_for(program=3, preview=4, style=2)
        self.assertEqual(command(dict(action='cut', revision=stale))[1], 409)
        for i, (action, code, value, result) in enumerate([
                ('preview', b'CPvI', 1, (3, 1, 2)),
                ('program', b'CPgI', 2, (2, 1, 2)),
                ('style', b'CTTp', 3, (2, 1, 3)),
                ('cut', b'DCut', None, (1, 2, 3)),
                ('auto', b'DAut', None, (2, 1, 3))], 4):
            request = dict(action=action, input=value, revision=state['revision'])
            after, status = command(request)
            self.assertEqual(status, 202)
            self.assertTrue(after['pending'])
            self.assertEqual(after['program'], state['program'])
            self.assertEqual(command(request)[1], 409)
            packet = self.peer.recv(1024)
            while len(packet) == 12:
                packet = self.peer.recv(1024)
            self.assertEqual(packet[16:20], code)
            if value is not None:
                self.assertEqual(packet[22 if action == 'style' else 23], value)
            self.send(i, buses(*result))
            state = self.wait_for(program=result[0], preview=result[1], style=result[2], pending=False)
        self.send(10, buses(2, 1, 3, True))
        state = self.wait_for(moving=True)
        self.assertEqual(command(dict(action='cut', revision=state['revision']))[1], 409)

    def test_rotation(self):
        def command(action, **kw):
            payload = dict(action=action, revision=self.switcher.state()['revision'], **kw)
            result, status = self.switcher.command(payload, [1,0,1,0])
            self.assertLess(status, 300, result)

        def receive(code):
            packet = self.peer.recv(1024)
            while len(packet) == 12:
                packet = self.peer.recv(1024)
            self.assertEqual(packet[16:20], code)
            return packet

        command('take', input=3)
        self.assertEqual(receive(b'CPvI')[23], 3)
        self.send(3, buses(1,3))
        receive(b'DAut')
        self.send(4, buses(1,3,moving=True))
        self.wait_for(moving=True)
        self.send(5, buses(3,1))
        self.wait_for(program=3, pending=False)
        command('rotate', mode='auto')
        receive(b'DAut')
        self.send(6, buses(1,3))
        self.wait_for(program=1, pending=False)
        self.assertTrue(self.switcher.state()['rotation'])
        self.send(7, buses(4,3))
        self.wait_for(program=4, rotation=None)
        command('rotate', mode='cut')
        self.assertEqual(receive(b'CPgI')[23], 1)
        self.send(8, buses(1,3))
        self.wait_for(program=1, pending=False)
        start = time.monotonic()
        self.assertEqual(receive(b'CPgI')[23], 3)
        self.assertGreater(time.monotonic()-start, .85)
        self.send(9, buses(3,1))
        self.wait_for(program=3, pending=False)
        command('program', input=2)
        self.assertEqual(receive(b'CPgI')[23], 2)
        self.send(10, buses(2,1))
        self.wait_for(program=2, rotation=None)
        command('rotate', mode='cut')
        command('stop')
        self.wait_for(rotation=None)

    def test_disconnect_reconnect(self):
        before = self.switcher.state()['revision']
        self.wait_for(connected=False)
        self.assertEqual(self.switcher.command(dict(action='cut', revision=before))[1], 503)
        self.handshake()
        self.assertNotEqual(self.switcher.state()['revision'], before)


class RoutesTest(unittest.TestCase):
    def test_controls(self):
        with patch.dict(os.environ, DATABASE_URL='sqlite:///:memory:'):
            app = create_app()
        client = app.test_client()
        for path in ('/simulator', '/simulator/state', '/simulator/admin'):
            self.assertEqual(client.get(path).status_code, 404)
        self.assertNotIn(b'/simulator', client.get('/user/').data)
        self.assertIn(b'camera-panel', client.get('/user/').data)
        self.assertFalse(client.get('/api/atem/state').json['connected'])
        headers = {'X-ATEM-Control':'1'}
        def post(route, **body):
            return client.post('/api/atem/' + route, json=body, headers=headers)
        self.assertEqual(post('command', action='cut').status_code, 503)
        self.assertEqual(post('command', action='program', input=5).status_code, 400)
        self.assertNotEqual(post('setup', ip='').status_code, 200)
        self.assertNotIn(b'input-plan', client.get('/user/').data)
        self.assertEqual(client.get('/api/atem/state').json['labels'], ['Camera 1','Camera 2','Camera 3','Lyrics'])
        with patch.dict(os.environ, ATEM_SERVER_MODE='hosted'):
            self.assertEqual(client.get('/api/atem/state').json['server'], 'Hosted')
        self.assertEqual(post('timings', seconds=[1,2,0,0]).status_code, 403)
        with client.session_transaction() as session:
            session['_user_id'] = '1'
        self.assertEqual(post('timings', seconds=[1,0,0,0]).status_code, 400)
        self.assertEqual(post('timings', seconds=[30,5,4,0]).status_code, 200)
        self.assertEqual(client.get('/api/atem/state').json['timings'], [30,5,4,0])
        self.assertIn(b'input-plan', client.get('/admin/settings').data)
        self.assertNotIn(b'input-plan', client.get('/user/').data)
        labels = ['Pulpit','Wide','Choir','Lyrics laptop']
        self.assertEqual(post('timings', seconds=[30,6,6,0], labels=labels).status_code, 200)
        self.assertEqual(post('timings', seconds=[10,1,1,1], labels=[' ']*4).status_code, 400)
        state = client.get('/api/atem/state').json
        self.assertEqual(state['labels'], labels)
        self.assertEqual(state['timings'], [30,6,6,0])
        self.assertIn(b'atem-address', client.get('/admin/settings').data)
        self.assertEqual(post('setup', ip='8.8.8.8').status_code, 400)
        with patch.object(app.extensions['atem'], 'configure') as configure:
            self.assertEqual(post('setup', ip='192.168.1.50').status_code, 200)
            configure.reset_mock()
            client.get('/api/atem/state')
            configure.assert_called_once_with('192.168.1.50')
        headers['Origin'] = 'https://other.invalid'
        self.assertEqual(post('command', action='cut').status_code, 403)
        del headers['Origin']
        self.assertEqual(post('setup', ip='').status_code, 200)
        self.assertEqual(client.post('/api/atem/setup', json={'ip':''}).status_code, 403)
        with patch('blueprints.atem.discover', return_value=[{'ip':'192.168.1.8','name':'ATEM'}]):
            self.assertEqual(post('discover').json['devices'][0]['name'], 'ATEM')
        with patch('blueprints.atem.auth_required', return_value=True):
            guest = app.test_client()
            self.assertEqual(guest.get('/api/atem/state').status_code, 401)
            self.assertEqual(guest.post('/api/atem/command', json={'action':'cut'}, headers=headers).status_code, 401)
