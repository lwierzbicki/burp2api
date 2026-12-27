#!/usr/bin/env python3
"""Live smoke test for a burp2api extension loaded in Burp Suite Professional.

The offline suites never load the extension in Burp, so route ordering, the
access guard and the Montoya wiring are only proven here. Run it after loading
a freshly built jar:

    python tests/smoke_live.py
    BURP2API_TOKEN=... python tests/smoke_live.py --base-url http://127.0.0.1:7850

The only request it sends through Burp targets the extension's own /health on
loopback. It starts no scan or crawl. It prints status codes and field names
only, never captured content. Standard library only.
"""

import argparse
import base64
import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

SMOKE_TAG = "b2a-smoke"

# GET routes that need a query string to answer 200.
QUERY_FOR = {
    "/proxy/search": "limit=2",
    "/proxy/history": "limit=2",
    "/proxy/search/metadata": "limit=2",
    "/proxy/search/request-body": "q=test&limit=2",
    "/proxy/search/response-body": "q=test&limit=2",
    "/proxy/search/download": "max_rows=1",
    "/proxy/har-export": "limit=2",
    "/scope/check": "url=http://example.com/",
}

# GET routes whose correct answer without parameters is a client error.
EXPECTED_STATUS = {
    "/collaborator/global-interactions": 400,  # requires secret_keys
    "/proxy/query/load": 400,  # requires name
}

# GET routes left out: they act on Burp or on other state rather than read it.
SKIP = {"/collaborator/discover-secrets"}


class Smoke:
    def __init__(self, base_url, token, verbose):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.verbose = verbose
        self.failures = []
        self.checks = 0
        parsed = urllib.parse.urlsplit(self.base_url)
        self.host = parsed.hostname
        self.port = parsed.port or 80

    def call(self, method, path, body=None, headers=None, raw_body=None, auth=True):
        data = raw_body
        request_headers = dict(headers or {})
        if body is not None:
            data = json.dumps(body).encode()
        if data is not None:
            request_headers.setdefault("Content-Type", "application/json")
        if auth and self.token:
            request_headers.setdefault("Authorization", "Bearer " + self.token)
        request = urllib.request.Request(self.base_url + path, data=data, method=method, headers=request_headers)
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.status, response.read(), response.headers
        except urllib.error.HTTPError as error:
            return error.code, error.read(), error.headers

    @staticmethod
    def parse(body):
        try:
            return json.loads(body)
        except ValueError:
            return None

    def check(self, name, ok, detail=""):
        self.checks += 1
        if not ok:
            self.failures.append(name + (": " + detail if detail else ""))
        if not ok or self.verbose:
            print(("ok   " if ok else "FAIL ") + name + (("  [" + detail + "]") if detail and not ok else ""))

    def expect_status(self, name, result, want):
        status, body, _ = result
        parsed = self.parse(body)
        detail = "got %s, want %s" % (status, want)
        if status != want and isinstance(parsed, dict):
            detail += ", error=%r" % (parsed.get("error"),)
        self.check(name, status == want, detail)
        return parsed

    # --- sections -----------------------------------------------------------

    def identity(self):
        status, body, _ = self.call("GET", "/health", auth=False)
        health = self.parse(body) or {}
        self.check("GET /health is 200 without a token", status == 200, "got %s" % status)
        self.check("health reports a connected database", health.get("database") == "connected",
                   "database=%r" % health.get("database"))
        version = self.expect_status("GET /version", self.call("GET", "/version"), 200) or {}
        print("extension %s, schema %s, %s" % (
            version.get("api_version"), version.get("schema_version"),
            (version.get("burp_version") or {}).get("version_string")))
        self.check("schema supports byte-exact capture", (version.get("schema_version") or 0) >= 12)

    def read_routes(self):
        catalog = self.expect_status("GET / (endpoint catalog)", self.call("GET", "/"), 200) or {}
        endpoints = catalog.get("endpoints") or []
        paths = sorted({e.get("path") for e in endpoints
                        if isinstance(e, dict) and e.get("method") == "GET" and e.get("path")})
        self.check("endpoint catalog lists GET routes", len(paths) > 30, "%d listed" % len(paths))
        for path in paths:
            if "{" in path or path in SKIP or path.startswith("/ws/stream"):
                continue
            query = QUERY_FOR.get(path)
            self.expect_status("GET " + path, self.call("GET", path + ("?" + query if query else "")),
                               EXPECTED_STATUS.get(path, 200))

    def not_found(self):
        parsed = self.expect_status("unmatched path is 404", self.call("GET", "/b2a-smoke/no-such-route"), 404) or {}
        self.check("unmatched path says endpoint not found", parsed.get("message") == "API endpoint not found")
        for path, marker in (("/scanner/tasks/b2a-smoke-missing", "Task not found"),
                             ("/bchecks/b2a-smoke-missing", "BCheck not found"),
                             ("/config/profiles/b2a-smoke-missing", "profile not found")):
            status, body, _ = self.call("GET", path)
            self.check("GET %s keeps its own 404 body" % path,
                       status == 404 and marker.encode() in body and b"API endpoint not found" not in body,
                       "status %s" % status)

    def bad_bodies(self):
        for path in ("/proxy/send", "/proxy/replay", "/proxy/tag", "/session/tag", "/bchecks/validate"):
            for label, raw in (("empty", b""), ("malformed", b"{not json"), ("array", b"[1]")):
                self.expect_status("POST %s with %s body" % (path, label),
                                   self.call("POST", path, raw_body=raw,
                                             headers={"Content-Type": "application/json"}), 400)
        self.expect_status("POST /proxy/send without url",
                           self.call("POST", "/proxy/send", {"method": "GET"}), 400)
        self.expect_status("download rejects max_rows=0",
                           self.call("GET", "/proxy/search/download?max_rows=0"), 400)
        # A file of our own with a non-.bcheck name. A build that still imports it
        # gets the stray entry deleted again, so the check leaves nothing behind.
        with tempfile.NamedTemporaryFile("w", suffix=".txt", prefix="b2a-smoke-") as probe:
            probe.write("not a bcheck\n")
            probe.flush()
            status, body, _ = self.call("POST", "/bchecks/import-file", {"file_path": probe.name})
        self.check("import-file refuses a non-.bcheck path",
                   status >= 400 and b".bcheck" in body, "status %s" % status)
        created = (self.parse(body) or {}).get("bcheck_id") or (self.parse(body) or {}).get("id")
        if status < 400 and created:
            self.call("DELETE", "/bchecks/" + urllib.parse.quote(str(created)))

    def guard(self):
        own_origin = self.base_url
        cases = (
            ("foreign Host", {"Host": "evil.example"}, 403),
            ("foreign Host with port", {"Host": "evil.example:%d" % self.port}, 403),
            ("cross-site Origin", {"Origin": "https://evil.example"}, 403),
            ("null Origin", {"Origin": "null"}, 403),
            ("Sec-Fetch-Site cross-site", {"Sec-Fetch-Site": "cross-site"}, 403),
            ("Sec-Fetch-Site same-site", {"Sec-Fetch-Site": "same-site"}, 403),
            ("same Origin", {"Origin": own_origin}, 200),
            ("Sec-Fetch-Site same-origin", {"Sec-Fetch-Site": "same-origin"}, 200),
        )
        for name, headers, want in cases:
            for path in ("/health", "/version"):
                self.expect_status("guard: %s on %s" % (name, path), self.call("GET", path, headers=headers), want)
        self.expect_status("guard: cross-site preflight", self.call(
            "OPTIONS", "/proxy/search",
            headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"}), 403)
        if self.token:
            self.expect_status("token: missing token is 401", self.call("GET", "/version", auth=False), 401)
            self.expect_status("token: wrong token is 401",
                               self.call("GET", "/version", headers={"Authorization": "Bearer wrong"}), 401)

    def websocket(self, extra_headers=None, auth=True, listen_seconds=0.0, sink=None):
        """Returns the upgrade status; 101 means the socket opened."""
        headers = {
            "Host": "%s:%d" % (self.host, self.port),
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
            "Sec-WebSocket-Version": "13",
        }
        if auth and self.token:
            headers["Authorization"] = "Bearer " + self.token
        headers.update(extra_headers or {})
        request = "GET /ws/stream HTTP/1.1\r\n" + "".join("%s: %s\r\n" % kv for kv in headers.items()) + "\r\n"
        with socket.create_connection((self.host, self.port), timeout=5) as sock:
            sock.sendall(request.encode())
            received = b""
            while b"\r\n\r\n" not in received:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                received += chunk
            status = int(received.split(b" ", 2)[1]) if received else 0
            if sink is not None and status == 101:
                frames = received.split(b"\r\n\r\n", 1)[1]
                deadline = time.time() + listen_seconds
                sock.settimeout(0.5)
                while time.time() < deadline:
                    try:
                        chunk = sock.recv(65536)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    frames += chunk
                sink.append(frames)
            return status

    def websocket_guard(self):
        self.check("ws: plain upgrade opens", self.websocket() == 101)
        self.check("ws: same-origin upgrade opens", self.websocket({"Origin": self.base_url}) == 101)
        # Javalin 5 answers every refused upgrade with 401, whatever the gate chose.
        self.check("ws: cross-site Origin refused", self.websocket({"Origin": "https://evil.example"}) in (401, 403))
        self.check("ws: Sec-Fetch-Site cross-site refused",
                   self.websocket({"Sec-Fetch-Site": "cross-site"}) in (401, 403))
        if self.token:
            self.check("ws: upgrade without token refused", self.websocket(auth=False) == 401)

    def round_trip(self):
        frames = []
        listener = threading.Thread(target=self.websocket, kwargs={"listen_seconds": 6, "sink": frames})
        listener.start()
        time.sleep(1)
        marker = "b2a-smoke-%d" % int(time.time())
        target = "%s/health?%s" % (self.base_url, marker)
        sent = self.expect_status("POST /proxy/send (loopback /health)", self.call(
            "POST", "/proxy/send", {"method": "GET", "url": target, "session_tag": SMOKE_TAG}), 200) or {}
        listener.join()
        self.check("ws: stream delivered the capture", bool(frames) and marker.encode() in frames[0])
        request_id = sent.get("request_id")
        self.check("send returned a request_id", isinstance(request_id, int), "request_id=%r" % (request_id,))
        if not isinstance(request_id, int):
            return

        found = self.expect_status("search finds the sent request", self.call(
            "GET", "/proxy/search?url=%s&limit=5" % marker), 200) or {}
        ids = [row.get("id") for row in found.get("results") or []]
        self.check("search returns the id that send reported", request_id in ids)
        self.expect_status("GET raw capture", self.call("GET", "/proxy/history/%d/raw" % request_id), 200)
        self.expect_status("GET curl export", self.call("GET", "/proxy/request/%d/curl" % request_id), 200)
        replay = self.expect_status("POST /proxy/replay", self.call(
            "POST", "/proxy/replay", {"request_ids": [request_id]}), 200) or {}
        self.check("replay succeeded", replay.get("successful_replays") == 1)
        lineage = self.expect_status("GET replay lineage", self.call(
            "GET", "/proxy/replay/lineage/%d" % request_id), 200) or {}
        self.check("lineage records the replay", (lineage.get("replay_count") or 0) >= 1)
        self.expect_status("replay of an unknown id is 404", self.call(
            "POST", "/proxy/replay", {"request_ids": [2 ** 40]}), 404)
        self.expect_status("POST /proxy/tag", self.call(
            "POST", "/proxy/tag", {"request_id": request_id, "tag": SMOKE_TAG}), 200)
        self.expect_status("POST /proxy/comment", self.call(
            "POST", "/proxy/comment", {"request_id": request_id, "comment": "burp2api live smoke test"}), 200)

        status, body, headers = self.call("GET", "/proxy/search/download?format=json&max_rows=1&url=" + marker)
        export = self.parse(body) or {}
        self.check("download honours max_rows",
                   status == 200 and len(export.get("data") or []) == 1 and headers.get("X-Export-Rows") == "1"
                   and headers.get("X-Export-Truncated") == "true",
                   "status %s rows=%s truncated=%s" % (status, headers.get("X-Export-Rows"),
                                                         headers.get("X-Export-Truncated")))
        status, body, _ = self.call("GET", "/proxy/search/download?format=csv&max_rows=1&url=" + marker)
        self.check("csv download", status == 200 and body.count(b"\n") >= 1, "status %s" % status)

        name = marker
        self.expect_status("save query", self.call(
            "POST", "/proxy/query/save", {"name": name, "query_params": {"url": marker}}), 200)
        self.expect_status("load query", self.call("GET", "/proxy/query/load?name=" + name), 200)
        self.expect_status("delete query", self.call("DELETE", "/proxy/query/" + name), 200)
        self.expect_status("load deleted query is 404", self.call("GET", "/proxy/query/load?name=" + name), 404)

        self.expect_status("seed cookie jar", self.call(
            "POST", "/session/cookies", {"session_tag": SMOKE_TAG, "seed_host": self.host}), 200)
        self.expect_status("clear cookie jar", self.call("DELETE", "/session/cookies?session_tag=" + SMOKE_TAG), 200)

    def run(self):
        for section in (self.identity, self.read_routes, self.not_found, self.bad_bodies, self.guard,
                        self.websocket_guard, self.round_trip):
            try:
                section()
            except (OSError, ValueError) as error:
                self.check(section.__name__ + " completed", False, repr(error))
        print("%d checks, %d failed" % (self.checks, len(self.failures)))
        for failure in self.failures:
            print("  - " + failure)
        return 1 if self.failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--base-url", default=os.environ.get("BURP2API_URL", "http://127.0.0.1:7850"))
    parser.add_argument("--token", default=os.environ.get("BURP2API_TOKEN"),
                        help="bearer token (default: $BURP2API_TOKEN)")
    parser.add_argument("-v", "--verbose", action="store_true", help="print passing checks too")
    args = parser.parse_args()
    try:
        return Smoke(args.base_url, args.token, args.verbose).run()
    except urllib.error.URLError as error:
        print("cannot reach %s: %s" % (args.base_url, error.reason))
        return 2


if __name__ == "__main__":
    sys.exit(main())
