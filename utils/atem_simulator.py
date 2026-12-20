"""Local ATEM peer for rehearsal. No packets leave the loopback interface."""
import socket
import struct
import threading
import time

from utils.atem import Switcher, new_device


def block(name, payload):
    return struct.pack('!H2x4s', len(payload) + 8, name) + payload


def buses(program, preview, style=0, moving=False):
    return (block(b'PrgI', bytes([0, 0, 0, program]))
            + block(b'PrvI', bytes([0, 0, 0, preview, 0, 0, 0, 0]))
            + block(b'TrSS', bytes([0, style, 1, style, 1, 0, 0, 0]))
            + block(b'TrPs', bytes([0, int(moving), 0, 0, 0, 0, 0, 0])))


class Simulator:
    names = ('Pulpit', 'Wide', 'Choir', 'Audience')
    duration = 1.2

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.settimeout(.04)
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.client = None
        self.session = 0
        self.sequence = 0
        self.online = True
        self.program, self.preview, self.style = 1, 2, 0
        self.end = 0
        self.last = 'Ready for rehearsal'
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join()
        self.sock.close()

    def state(self):
        with self.lock:
            return dict(program=self.program, preview=self.preview, style=self.style,
                        remaining=max(0, self.end-time.monotonic()), duration=self.duration,
                        online=self.online, last=self.last)

    def press(self, action, value=None, source='Virtual ATEM'):
        with self.lock:
            if action == 'power':
                self.online = not self.online
                self.client = None
                self.end = 0
                self.last = 'Waiting for connection' if self.online else 'Switcher offline'
                return True
            if not self.online or self.end:
                return False
            if action in ('program', 'preview') and type(value) is int and 1 <= value <= 4:
                setattr(self, action, value)
            elif action == 'style' and type(value) is int and 0 <= value <= 3:
                self.style = value
            elif action == 'cut':
                self.program, self.preview = self.preview, self.program
            elif action == 'auto':
                self.end = time.monotonic() + self.duration
            else:
                return False
            self.last = source + ' · ' + action.title()
            self.update()
            return True

    def send(self, payload=b'', flag=1):
        if self.client:
            header = struct.pack('!HH6xH', flag << 11 | (12+len(payload)),
                                 self.session, self.sequence)
            self.sock.sendto(header + payload, self.client)
            self.sequence = self.sequence % 65535 + 1

    def update(self, prefix=b''):
        if self.sequence > 1 or prefix:
            self.send(prefix + buses(self.program, self.preview, self.style, bool(self.end)))

    def receive(self, packet, sender):
        with self.lock:
            if not self.online or len(packet) < 12:
                return
            if packet[0] == 16:
                self.client = sender
                self.session = self.session % 65535 + 1
                self.sequence = 0
                self.send(bytes([2, 0, 0, 1, 0, 0, 0, 0]), 2)
                return
            if self.client != sender or int.from_bytes(packet[2:4], 'big') != self.session:
                return
            if self.sequence == 1 and packet[0] == 128:
                labels = b''.join(block(b'InPr', struct.pack('!H20s4s10x', i, name.encode(),
                                                              name[:4].encode()))
                                  for i, name in enumerate(self.names, 1))
                self.update(labels)
                self.send()
                return
        if len(packet) >= 24:
            action = {b'CPvI':'preview', b'CPgI':'program', b'CTTp':'style',
                      b'DCut':'cut', b'DAut':'auto'}.get(packet[16:20])
            if action:
                self.press(action, packet[22 if action == 'style' else 23], 'App')

    def run(self):
        heartbeat = 0
        while not self.stop.is_set():
            try:
                self.receive(*self.sock.recvfrom(2048))
            except (socket.timeout, ConnectionResetError):
                pass
            with self.lock:
                now = time.monotonic()
                if self.end and now >= self.end:
                    self.program, self.preview = self.preview, self.program
                    self.end = 0
                    self.update()
                if now >= heartbeat and self.sequence > 1:
                    self.send()
                    heartbeat = now + .3


class RehearsalSwitcher(Switcher):
    def __init__(self, peer):
        def factory():
            device = new_device()
            device._udp.atem.UDPPort = peer.sock.getsockname()[1]
            return device
        super().__init__(factory)

    def configure(self, ip):
        super().configure('127.0.0.1')
