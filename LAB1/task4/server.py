#!/usr/bin/env python3
import asyncio
import hashlib
import os

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, H3Event, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, QuicEvent

from hypercorn.asyncio import serve as hypercorn_serve
from hypercorn.config import Config
from quart import Quart, Response, request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CERT_PATH = os.path.join(BASE_DIR, "cert.pem")
KEY_PATH = os.path.join(BASE_DIR, "key.pem")

HOST = "0.0.0.0"
PORT = 4433
ALT_SVC = 'h3=":4433"'


# TCP: classic HTTPS via Quart + Hypercorn
app = Quart(__name__)


def _tcp_proto() -> str:
    return "HTTP/" + request.http_version


@app.get("/")
async def tcp_index() -> Response:
    resp = Response("ok", status=200, mimetype="text/plain")
    resp.headers["Alt-Svc"] = ALT_SVC
    return resp


@app.get("/proto")
async def tcp_proto() -> Response:
    return Response(_tcp_proto(), status=200, mimetype="text/plain")


@app.post("/hash")
async def tcp_hash() -> Response:
    body = await request.get_data()
    digest = hashlib.sha256(body).hexdigest()
    return Response(digest, status=200, mimetype="text/plain")


# UDP: HTTP/3 over QUIC via aioquic
class H3ServerProtocol(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._http: H3Connection | None = None
        self._streams: dict[int, dict] = {}

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, ProtocolNegotiated) and event.alpn_protocol == "h3":
            self._http = H3Connection(self._quic)
        if self._http is not None:
            for http_event in self._http.handle_event(event):
                self._h3_event_received(http_event)

    def _h3_event_received(self, event: H3Event) -> None:
        if isinstance(event, HeadersReceived):
            self._streams[event.stream_id] = {
                "headers": dict(event.headers),
                "body": bytearray(),
            }
            if event.stream_ended:
                self._handle_request(event.stream_id)
        elif isinstance(event, DataReceived):
            stream = self._streams.get(event.stream_id)
            if stream is None:
                return
            stream["body"] += event.data
            if event.stream_ended:
                self._handle_request(event.stream_id)

    def _handle_request(self, stream_id: int) -> None:
        stream = self._streams.pop(stream_id, None)
        if stream is None:
            return
        headers = stream["headers"]
        method = headers.get(b":method", b"").decode()
        path = headers.get(b":path", b"").decode()

        if method == "GET" and path == "/":
            status, body = 200, b"ok"
        elif method == "GET" and path == "/proto":
            status, body = 200, b"HTTP/3"
        elif method == "POST" and path == "/hash":
            status = 200
            body = hashlib.sha256(bytes(stream["body"])).hexdigest().encode()
        else:
            status, body = 404, b"not found"

        self._http.send_headers(
            stream_id=stream_id,
            headers=[
                (b":status", str(status).encode()),
                (b"content-type", b"text/plain"),
                (b"alt-svc", ALT_SVC.encode()),
            ],
        )
        self._http.send_data(stream_id=stream_id, data=body, end_stream=True)
        self.transmit()


async def main() -> None:
    quic_config = QuicConfiguration(alpn_protocols=["h3"], is_client=False)
    quic_config.load_cert_chain(CERT_PATH, KEY_PATH)

    await serve(
        HOST,
        PORT,
        configuration=quic_config,
        create_protocol=H3ServerProtocol,
    )
    print(f"HTTP/3 (QUIC) listening on udp://{HOST}:{PORT}")

    hconfig = Config()
    hconfig.bind = [f"{HOST}:{PORT}"]
    hconfig.certfile = CERT_PATH
    hconfig.keyfile = KEY_PATH
    hconfig.alpn_protocols = ["h2", "http/1.1"]
    await hypercorn_serve(app, hconfig)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
