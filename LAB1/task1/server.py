from twisted.internet import protocol, reactor
from twisted.protocols.basic import LineReceiver

PORT = 9001


class LineProtocol(LineReceiver):

    delimiter = b"\n"

    def lineReceived(self, line):
        if line.endswith(b"\r"):
            line = line[:-1]

        text = line.decode("ascii", errors="replace")
        self.sendLine(self.handle(text).encode("ascii"))

    def handle(self, line):
        command, _, rest = line.partition(" ")

        if command == "PING":
            return "PONG"

        if command == "ECHO":
            return rest

        if command == "SET":
            key, sep, value = rest.partition(" ")
            if not key or not sep:
                return "ERR"
            self.factory.store[key] = value
            return "OK"

        if command == "GET":
            key = rest
            if not key:
                return "ERR"
            return self.factory.store.get(key, "NOT_FOUND")

        return "ERR"


class LineServerFactory(protocol.Factory):

    protocol = LineProtocol

    def __init__(self):
        self.store = {}


def main():
    reactor.listenTCP(PORT, LineServerFactory())
    reactor.run()


if __name__ == "__main__":
    main()
