#!/usr/bin/env python3
import os
import signal
import sys
import threading

from flask import Flask, request, Response
import stem.process

BASE = os.path.dirname(os.path.abspath(__file__))
HS_DIR = os.path.join(BASE, "hs_dir")
DATA_DIR = os.path.join(BASE, "tor_data")

BACKEND_HOST = "0.0.0.0"
BACKEND_PORT = 8090

# Flask app
app = Flask(__name__)

state = {"token": ""}
lock = threading.Lock()


@app.route("/", methods=["GET"])
def root():
    return Response("ok\n", status=200, mimetype="text/plain")


@app.route("/claim", methods=["GET", "POST"])
def claim():
    if request.method == "POST":
        token = request.get_data(as_text=True)
        with lock:
            state["token"] = token
        return Response("ok\n", status=200, mimetype="text/plain")
    with lock:
        token = state["token"]
    return Response(token, status=200, mimetype="text/plain")


def run_backend():
    app.run(host=BACKEND_HOST, port=BACKEND_PORT, threaded=True,
            use_reloader=False)


# Tor via stem
def launch_tor():
    config = {
        "SocksPort": "0",                 # server only, no client socks
        "DataDirectory": DATA_DIR,
        "HiddenServiceDir": HS_DIR,
        "HiddenServiceVersion": "3",
        "HiddenServicePort": "80 127.0.0.1:%d" % BACKEND_PORT,
    }

    def printline(line):
        pass

    proc = stem.process.launch_tor_with_config(
        config=config,
        tor_cmd="/opt/homebrew/bin/tor",
        init_msg_handler=printline,
        take_ownership=True,
        timeout=120,
    )
    return proc


def main():
    t = threading.Thread(target=run_backend, daemon=True)
    t.start()

    tor_proc = launch_tor()

    hostname_path = os.path.join(HS_DIR, "hostname")
    with open(hostname_path) as f:
        onion = f.read().strip()
    print("ONION_ADDRESS=%s" % onion, flush=True)
    print("SERVICE_READY", flush=True)

    def shutdown(signum, frame):
        try:
            tor_proc.terminate()
        except Exception:
            pass
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    tor_proc.wait()


if __name__ == "__main__":
    main()
