"""In-process loopback HTTP integration tests for owner sessions and safeguards."""
import concurrent.futures
import contextlib
import http.client
import io
import json
import threading
import unittest

import panel


class Stub:
    def __init__(self):
        self.reads = 0
        self.actions = []

    def snapshot(self):
        self.reads += 1
        return {"role": "direct", "users": []}

    def perform(self, data):
        self.actions.append(data)
        if data.get("action") == "failure":
            raise ValueError("private-test-value")
        return {"ok": True}


class OwnerApi(unittest.TestCase):
    def setUp(self):
        self.stub = Stub()
        self.server = panel.Server(self.stub, 0)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": .02}, daemon=True)
        self.thread.start()
        self.token = self.server.owner.token
        self.addCleanup(self.close)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def call(self, path, data=None, **headers):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        method = "POST" if data is not None else "GET"
        if data is not None:
            data = json.dumps(data).encode()
            headers.setdefault("Content-Type", "application/json")
            headers.setdefault("Origin", self.server.origin)
        headers.setdefault("X-Mtevil-Request", "panel")
        try:
            conn.request(method, path, data, headers)
            res = conn.getresponse()
            return res.status, res.headers, res.read()
        finally:
            conn.close()

    def login(self):
        status, headers, body = self.call("/api/session", {"token": self.token})
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("no-store", headers["Cache-Control"])
        return {"Cookie": cookie.split(";",1)[0], "X-Mtevil-Csrf": json.loads(body)["csrf"]}

    def test_only_local_exact_host_and_origin(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        for host in ["example.com", "localhost:8787", "127.0.0.1", "127.0.0.1:22"]:
            self.assertEqual(self.call("/", Host=host)[0],403)
        for origin in ["", "null", "http://127.0.0.1:22", "https://example.com"]:
            self.assertEqual(self.call("/api/session", {"token":self.token}, Origin=origin)[0],403)
        self.assertEqual(self.call("/api/state")[0],401)
        self.assertEqual(self.stub.reads,0)
        self.login()

    def test_single_use_token_and_csrf(self):
        self.assertEqual(self.call("/api/session", {"token":"bad"})[0],401)
        auth = self.login()
        self.assertEqual(self.call("/api/session", {"token":self.token})[0],401)
        self.assertEqual(self.call("/api/state",**auth)[0],200)
        self.assertEqual(self.call("/api/state",**dict(auth,Origin="https://example.com"))[0],403)
        for changes in [{"Origin":"null"}, {"X-Mtevil-Csrf":""}, {"Cookie":""},
                        {"Cookie":auth["Cookie"]+"; "+auth["Cookie"]}]:
            self.assertEqual(self.call("/api/action",{},**{**auth, **changes})[0],403)
        self.assertFalse(self.stub.actions)
        self.assertEqual(self.call("/api/action",{"action":"doctor"},**auth)[0],200)
        self.assertEqual(len(self.stub.actions),1)
        self.assertEqual(self.call("/api/logout",{},**auth)[0],200)
        self.assertEqual(self.call("/api/state",**auth)[0],401)

    def test_one_concurrent_login_and_one_cached_snapshot(self):
        with concurrent.futures.ThreadPoolExecutor(5) as pool:
            responses = list(pool.map(lambda _: self.call("/api/session", {"token":self.token}),range(5)))
            self.assertCountEqual([row[0] for row in responses],[200,401,401,401,401])
            _, session_headers, body=next(row for row in responses if row[0]==200)
            cookie = session_headers["Set-Cookie"].split(";",1)[0]
            key=json.loads(body)["csrf"]
            results = list(pool.map(lambda _: self.call("/api/state",Cookie=cookie,**{"X-Mtevil-Csrf":key})[0],range(15)))
            self.assertEqual(results, [200]*15)
            self.assertEqual(self.stub.reads,1)

    def test_expired_login_and_session(self):
        self.server.owner.token_deadline=0
        self.assertEqual(self.call("/api/session",{"token":self.token})[0],401)
        self.server.owner.token_deadline=float("inf")
        auth=self.login()
        self.server.owner.expires=0
        self.assertEqual(self.call("/api/state",**auth)[0],401)

    def test_no_ambient_file_reads_logging_or_disclosure(self):
        log = io.StringIO()
        with contextlib.redirect_stderr(log), contextlib.redirect_stdout(log):
            for path in ["/../setup.py","/%2e%2e/config.json","/panel.py","/panel.js?private-test-value","//panel.js"]:
                self.assertIn(self.call(path)[0],(403,404))
            status,headers,body=self.call("/")
            self.assertEqual(status,200)
            self.assertNotIn(self.token.encode(),body)
            self.assertIn("frame-ancestors 'none'",headers["Content-Security-Policy"])
            self.assertNotIn("unsafe-inline", headers["Content-Security-Policy"])
            auth=self.login()
            status,_,body=self.call("/api/action",{"action":"failure"},**auth)
            self.assertEqual(status,503)
            self.assertNotIn(b"private-test-value",body)
            self.assertEqual(self.call("/api/action",{"name":"a"*4096},**auth)[0],413)
            self.assertEqual(self.call("/api/action",{},**auth,**{"Content-Type":"text/plain"})[0],415)
        self.assertEqual(log.getvalue(),"")

    def test_cookie_alone_cannot_bootstrap_a_different_origin_or_tab(self):
        auth=self.login()
        self.assertEqual(self.call("/api/state",Cookie=auth["Cookie"])[0],401)
        self.assertNotIn("csrf",json.loads(self.call("/api/state",**auth)[2]))

    def test_rates_require_same_process_and_monotonic_counts(self):
        def counters(stamp,total,start=10):
            return dict(running=True,ts_unix_ms=stamp,started_unix_ms=start,downstream_tx_bytes=total,
                users=[dict(name="alice",primary=False,from_client_bytes=total,to_client_bytes=total)])
        old=counters(1000,1234)
        now=counters(6000,6251234)
        panel.rates(now,old)
        self.assertEqual(now["to_clients_mbps"],10)
        self.assertEqual(now["users"][0]["rate_mbps"],20)
        for other in (counters(6000,100),counters(999,2000),counters(6000,7000000,40)):
            panel.rates(other,old)
            self.assertIsNone(other.get("to_clients_mbps"))
            self.assertIsNone(other["users"][0].get("rate_mbps"))

    def test_five_second_poll_is_timed_from_start_of_collection(self):
        from unittest.mock import patch
        clock=[100.]
        def collect():
            self.stub.reads+=1
            clock[0]+=1
            return {"users":[]}
        with patch.object(self.stub, "snapshot", collect), patch.object(panel.time, "monotonic", lambda: clock[0]):
            self.server.snapshot()
            clock[0]=104
            self.server.snapshot()
            self.assertEqual(self.stub.reads,1)
            clock[0]=105
            self.server.snapshot()
            self.assertEqual(self.stub.reads,2)
