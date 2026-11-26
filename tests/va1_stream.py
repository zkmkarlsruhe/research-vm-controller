"""In-memory duplex streams for FakeAgent: exercise the wire without OS networking."""

from queue import Empty, Queue


class Stream:
    def __init__(self):
        self.incoming = Queue()
        self.buffer = bytearray()
        self.timeout = None
        self.peer = None
        self.closed = False

    def settimeout(self, timeout):
        self.timeout = timeout

    def recv(self, size):
        if not self.buffer:
            try:
                chunk = self.incoming.get(timeout=self.timeout)
            except Empty:
                raise TimeoutError("stream read timed out") from None
            if chunk is None:
                return b""
            self.buffer.extend(chunk)
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def sendall(self, data):
        if self.closed or self.peer.closed:
            raise BrokenPipeError("stream closed")
        self.peer.incoming.put(bytes(data))

    def shutdown(self, how):
        self.close()

    def close(self):
        if not self.closed:
            self.closed = True
            self.peer.incoming.put(None)
            self.incoming.put(None)


def connect(agent, timeout):
    client, server = Stream(), Stream()
    client.peer, server.peer = server, client
    client.settimeout(timeout)
    agent.start(server)
    return client
