"""Offline checks for the iRODS-side authentication scheme configuration.

Set IRODS_HTTP_API_BINARY to the path of a built irods_http_api executable.
These tests do not require a running iRODS server.
"""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class TestAuthenticationSchemeConfiguration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = os.environ.get('IRODS_HTTP_API_BINARY')
        if not cls.binary:
            raise unittest.SkipTest('Set IRODS_HTTP_API_BINARY to test the built executable')

    def setUp(self):
        template = subprocess.run(
            [self.binary, '--dump-config-template'],
            check=True, capture_output=True, text=True)
        self.config = json.loads(template.stdout)
        del self.config['http_server']['authentication']['openid_connect']

    def run_with_config(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.json'
            path.write_text(json.dumps(self.config))
            return subprocess.run(
                [self.binary, str(path)], capture_output=True, text=True, timeout=10)

    def test_template_defaults_to_native(self):
        self.assertEqual(self.config['irods_client']['authentication_scheme'], 'native')

    def test_rejects_unknown_scheme(self):
        for scheme in ('invalid', 'pam_password'):
            with self.subTest(scheme=scheme):
                self.config['irods_client']['authentication_scheme'] = scheme
                result = self.run_with_config()
                self.assertNotEqual(result.returncode, 0)
                output = result.stdout + result.stderr
                self.assertTrue('authentication_scheme' in output or 'authentication scheme' in output)

    def test_irods_requires_tls(self):
        self.config['irods_client']['authentication_scheme'] = 'irods'
        self.config['irods_client']['tls']['client_server_policy'] = 'CS_NEG_REFUSE'
        result = self.run_with_config()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('CS_NEG_REQUIRE', result.stdout + result.stderr)

    def test_irods_rejects_compatibility_mode(self):
        self.config['irods_client']['authentication_scheme'] = 'irods'
        self.config['irods_client']['enable_4_2_compatibility'] = True
        result = self.run_with_config()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('compatibility mode', result.stdout + result.stderr)
