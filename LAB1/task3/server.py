import os
import ssl
import threading

from flask import Flask, jsonify, request, make_response
from werkzeug.serving import make_server, WSGIRequestHandler

import gencert

HERE = os.path.dirname(os.path.abspath(__file__))
KEY_PATH = os.path.join(HERE, "server.key")
CERT_PATH = os.path.join(HERE, "server.crt")
CA_PATH = os.path.join(HERE, "ca.crt")

PASSWORD = "netsec"

SESSIONS = {}
COOKIE_NAME = "session"


# 8443: TLS + session login
app = Flask(__name__)


@app.get("/")
def index():
    return "NetSec HTTPS lab\n", 200


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    user = data.get("user")
    password = data.get("password")

    if not user or password != PASSWORD:
        return jsonify({"error": "unauthorized"}), 401

    token = os.urandom(32).hex()
    SESSIONS[token] = user

    resp = make_response(jsonify({"user": user}), 200)
    resp.set_cookie(
        COOKIE_NAME,
        token,
        secure=True,
        httponly=True,
        samesite="Strict",
        path="/",
    )
    return resp


@app.get("/me")
def me():
    token = request.cookies.get(COOKIE_NAME)
    user = SESSIONS.get(token) if token else None
    if not user:
        return jsonify({"error": "unauthorized"}), 401
    return jsonify({"user": user}), 200


# 8444: mTLS
mtls_app = Flask("mtls")


def _client_cn():
    cert = request.environ.get("peercert")
    if not cert:
        return None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


@mtls_app.get("/whoami")
def whoami():
    cn = _client_cn()
    if not cn:
        return "no client certificate\n", 401, {"Content-Type": "text/plain"}
    return cn, 200, {"Content-Type": "text/plain; charset=utf-8"}


class PeerCertRequestHandler(WSGIRequestHandler):

    def make_environ(self):
        environ = super().make_environ()
        try:
            environ["peercert"] = self.connection.getpeercert()
        except Exception:
            environ["peercert"] = None
        return environ


# TLS contexts
def tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)
    return ctx


def mtls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=CA_PATH)
    return ctx


def ensure_cert():
    if not (os.path.exists(CERT_PATH) and os.path.exists(KEY_PATH)):
        gencert.generate()


def make_servers():
    ensure_cert()
    tls_srv = make_server(
        "0.0.0.0", 8443, app, threaded=True, ssl_context=tls_context()
    )
    mtls_srv = make_server(
        "0.0.0.0",
        8444,
        mtls_app,
        threaded=True,
        ssl_context=mtls_context(),
        request_handler=PeerCertRequestHandler,
    )
    return tls_srv, mtls_srv


def main():
    tls_srv, mtls_srv = make_servers()
    t1 = threading.Thread(target=tls_srv.serve_forever, daemon=True)
    t2 = threading.Thread(target=mtls_srv.serve_forever, daemon=True)
    t1.start()
    t2.start()
    print("8443 TLS and 8444 mTLS listening")
    try:
        while True:
            t1.join(1)
            t2.join(1)
    except KeyboardInterrupt:
        tls_srv.shutdown()
        mtls_srv.shutdown()


if __name__ == "__main__":
    main()
