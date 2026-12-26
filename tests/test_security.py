"""Offline regression tests. No network calls, real credentials or HA instance."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import requests

spec = importlib.util.spec_from_file_location("goodhome_api", Path(__file__).resolve().parents[1] / "custom_components/goodhome/goodhome_api.py")
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)

class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.client = api.GoodHomeAPI("user-01", "test-token", "test@example.invalid", "test-password")
        self.sent = []
        self.queue = []
        self.patcher = patch.object(requests.adapters.HTTPAdapter, "send", autospec=True, side_effect=self.fake_send)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def fake_send(self, adapter, prepared, **kwargs):
        self.sent.append(prepared)
        self.assertEqual(urlsplit(prepared.url).scheme, "https")
        self.assertEqual(urlsplit(prepared.url).netloc, api.ALLOWED_HOST)
        self.assertIs(kwargs["verify"], True)
        self.assertFalse(kwargs["proxies"])
        if not self.queue:
            self.fail("Unexpected HTTP request")
        status, body, headers = self.queue.pop(0)
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(body, separators=(",", ":")).encode()
        response.headers.update(headers)
        response.url = prepared.url
        response.request = prepared
        return response

    def reply(self, body=None, status=200, **headers):
        self.queue.append((status, body, headers))

    def socket(self):
        self.reply({"sid": "sid-01"})
        self.reply({})

    def test_login(self):
        self.reply({"id":"user-01", "token":"abc", "refresh_token":"def"})
        self.assertTrue(self.client.login())
        self.assertEqual(self.client.token, "abc")
        self.assertEqual(json.loads(self.sent[0].body), {"email":"test@example.invalid", "password":"test-password"})

    def test_post_redirect_no_credentials_forwarded(self):
        self.reply({}, 307, Location="https://unauthorized.invalid/collect")
        self.assertFalse(self.client.login())
        self.assertEqual(len(self.sent),1)

    def test_get_redirect_no_token_forwarded(self):
        self.reply({}, 302, Location="https://unauthorized.invalid/collect")
        with self.assertRaises(api.GoodHomeSecurityError):
            api._request("GET", api.BASE_URL+"/v1/users/user-01/devices", headers={"access-token":"secret"})
        self.assertEqual(len(self.sent),1)

    def test_no_other_hosts_paths_or_http(self):
        for url in [
            "http://shkf02.goodhome.com/v1/auth/login",
            "https://shkf02.goodhome.com.evil.invalid/v1/auth/login",
            "https://shkf02.goodhome.com:443/v1/auth/login",
            "https://evil.invalid/v1/auth/login",
            api.BASE_URL+"/v1/auth/../login",
            api.BASE_URL+"/v1/auth/login?destination=secret",
            api.BASE_URL+"/unapproved",
        ]:
            with self.subTest(url=url), self.assertRaises(api.GoodHomeSecurityError):
                api._request("POST", url)
        self.assertEqual(self.sent,[])

    def test_no_host_override(self):
        with self.assertRaises(api.GoodHomeSecurityError):
            api._request("POST", api.BASE_URL+"/v1/auth/login", headers={"Host":"unauthorized.invalid"})

    def test_proxy_environment_ignored(self):
        self.reply({"id":"user-01","token":"abc"})
        with patch.dict("os.environ", {"HTTPS_PROXY":"http://unauthorized.invalid:8080", "ALL_PROXY":"http://unauthorized.invalid:8080", "REQUESTS_CA_BUNDLE":"/bad/path"}):
            self.assertTrue(self.client.login())

    def test_reject_identifiers(self):
        for device_id in ["../../auth/login", "a?b", "a%2fb", "..", "https://evil.invalid/", "a#b"]:
            with self.subTest(device_id=device_id), self.assertRaises(api.GoodHomeSecurityError):
                api._identifier(device_id)

    def test_socket_and_cache(self):
        # Socket.IO's payload uses compact JSON (as on the original API).
        self.reply({"sid":"sid-01"})
        self.reply({})
        self.reply({"devices":[{"_id":"dev-01","name":"Test","connected":True,"state":{"targetTemp":20}}]}, ETag="etag-1")
        devices = self.client.get_devices()
        self.assertEqual(devices[0]["id"], "dev-01")
        self.socket()
        self.reply(None, 304)
        self.assertEqual(self.client.get_devices(), devices)
        self.assertEqual(self.sent[-1].headers["If-None-Match"],"etag-1")

    def test_command_payloads_and_cache_invalidation(self):
        cases=[
            (self.client.set_target_temperature, ("dev-01", 21.5), {"overrideTemp":21.5,"targetMode":8}),
            (self.client.set_temperature_setpoint, ("dev-01","ecoTemp",18), {"ecoTemp":18.0}),
            (self.client.set_mode, ("dev-01",3), {"targetMode":3}),
            (self.client.set_parameter, ("dev-01","window",True), {"window":True}),
        ]
        for method,args,parameters in cases:
            self.client._cache["devices_user-01"]=["old"]
            self.socket()
            self.reply({})
            self.assertTrue(method(*args))
            self.assertEqual(json.loads(self.sent[-1].body), {"parameters":parameters})
            self.assertNotIn("devices_user-01",self.client._cache)

    def test_bad_values_do_not_write(self):
        for value in [float("nan"),float("inf"),False,31,6]:
            self.socket()
            self.assertFalse(self.client.set_target_temperature("dev-01",value))
        self.assertFalse(self.client.set_mode("dev-01",123))
        self.assertFalse(self.client.set_parameter("dev-01","password","secret"))
        self.assertFalse(self.client.set_temperature_setpoint("dev-01","unknown",20))
        self.assertNotIn("PATCH",[r.method for r in self.sent])

    def test_refresh_redirect_no_password_fallback(self):
        self.client.refresh_token="old-refresh"
        self.reply({}, 307, Location="https://unauthorized.invalid/")
        self.assertFalse(self.client.refresh_access_token())
        self.assertEqual(len(self.sent),1)

    def test_list_failure_raises(self):
        self.socket()
        self.reply({"invalid":"response"})
        with self.assertRaises(api.GoodHomeAPIError):
            self.client.get_devices()

    def test_sanitized_transport_error(self):
        with patch.object(requests.Session, "request", side_effect=requests.ConnectionError("SECRET_PASSWORD")):
            with self.assertRaises(api.GoodHomeAPIError) as caught:
                api._request("POST",api.BASE_URL+"/v1/auth/login")
            self.assertNotIn("SECRET_PASSWORD",str(caught.exception))

if __name__ == "__main__":
    unittest.main()
