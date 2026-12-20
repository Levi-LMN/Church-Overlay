import os
import runpy
import sys
import unittest
from unittest.mock import patch


class HostedTest(unittest.TestCase):
    def test_passenger_import_without_windows_dependencies(self):
        with patch.dict(os.environ, DATABASE_URL='sqlite:///:memory:', ATEM_SERVER_MODE='hosted'), \
                patch.dict(sys.modules, waitress=None, PyATEMMax=None, zeroconf=None):
            app = runpy.run_path('run.py', run_name='wsgi')['app']
            client = app.test_client()
            self.assertEqual(client.get('/user/').status_code, 200)
            self.assertEqual(client.get('/api/atem/state').json['server'], 'Hosted')
