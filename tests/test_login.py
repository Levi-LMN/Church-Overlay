import os
import unittest
from unittest.mock import patch

from requests.exceptions import ConnectionError
from app import create_app
from extensions import oauth


class SignInTest(unittest.TestCase):
    def test_default_church_identity(self):
        from models import Church, OverlaySnapshot
        with patch.dict(os.environ, DATABASE_URL='sqlite:///:memory:'):
            app = create_app()
        with app.app_context():
            church = Church.query.one()
            self.assertEqual(church.name, 'Chrisco Church Thika')
            self.assertEqual(church.description, 'The Joyful Assembly')
            self.assertEqual(OverlaySnapshot.query.one().scene['church'],
                             dict(name=church.name, description=church.description))

    def test_network_failure_returns_to_login(self):
        with patch.dict(os.environ, DATABASE_URL='sqlite:///:memory:'):
            app = create_app()
        with app.test_client() as client, app.app_context():
            for route, method in [('/login/google', 'authorize_redirect'),
                                  ('/authorize', 'authorize_access_token')]:
                with patch.object(oauth.google, method, side_effect=ConnectionError()):
                    result = client.get(route)
                    self.assertEqual(result.status_code, 302)
                    self.assertEqual(result.location, '/login?reason=google_network')
                    self.assertIn(b'could not reach Google', client.get(result.location).data)
