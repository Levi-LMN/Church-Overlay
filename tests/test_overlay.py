import os
import unittest
from unittest.mock import patch

from app import create_app


class OverlayTest(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, DATABASE_URL='sqlite:///:memory:'):
            self.client = create_app().test_client()

    def state(self):
        return self.client.get('/api/overlay/state').get_json()

    def update(self, **data):
        return self.client.post('/api/overlay/update', json=data)

    def test_invalid_or_stale_updates_leave_scene_unchanged(self):
        original = self.state()
        live = self.update(mode='minister', minister_name='Alice').json['state']
        self.assertEqual(self.update(mode='sermon', sermon_id=404).status_code, 400)
        self.assertEqual(self.update(mode='minister', minister_name=' ').status_code, 400)
        self.assertEqual(self.update(mode='hidden', expected_version=original['version']).status_code, 409)
        self.assertEqual(self.state(), live)

    def test_confirmation_is_recent_and_version_specific(self):
        live = self.update(mode='sermon', sermon_title='Hello').json['state']
        self.assertFalse(live['confirmed'])
        def confirm():
            return self.client.post('/api/overlay/confirm', json={'version': live['version']})
        self.assertEqual(confirm().status_code, 204)
        self.assertTrue(self.state()['confirmed'])
        with patch('time.time', return_value=live['timestamp'] + 20):
            self.assertFalse(self.state()['confirmed'])
        self.update(mode='hidden')
        confirm()
        self.assertFalse(self.state()['confirmed'])
        self.assertEqual(self.state()['mode'], 'hidden')
        self.client.post('/api/overlay/confirm', json={'version': self.state()['version']})
        self.assertTrue(self.state()['confirmed'])
