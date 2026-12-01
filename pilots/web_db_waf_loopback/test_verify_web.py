import json
import unittest
from unittest.mock import patch
import verify_web as v

class Checks(unittest.TestCase):
    def test_health(self):
        b=json.dumps(dict(component='web-pilot',outcome='ready',scope='isolated-lab',database_checked=False)).encode()
        self.assertTrue(v.assess(v.CASES[0],200,b))
    def test_db(self):
        b=json.dumps(dict(component='web-pilot',outcome='db_read_verified',transport='local_unix_socket',rows=1,remote_network_verified=False)).encode()
        self.assertTrue(v.assess(v.CASES[1],200,b))
    def test_unavailable(self):
        self.assertFalse(v.assess(v.CASES[1],503,b'{}'))
    def test_waf_observation(self):
        self.assertTrue(v.assess(v.CASES[2],403,b'Forbidden'))
        self.assertFalse(v.assess(v.CASES[2],200,b'{}'))
    def test_redirect_denied(self):
        self.assertIsNone(v.NoRedirect().redirect_request(None,None,302,'',{},'http://example.org'))
    def test_execution_gate(self):
        with patch('sys.argv',['probe','--agreement-reference','test']),patch.object(v,'fetch') as f:
            with self.assertRaises(SystemExit):v.main()
            f.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)
