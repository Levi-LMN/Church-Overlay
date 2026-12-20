"""One Ethernet connection per app process. Only the switcher sets tally state."""
import ipaddress
import logging
import secrets
import threading
import time

LOG = logging.getLogger(__name__)
NETWORKS = tuple(map(ipaddress.ip_network, (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16')))


def local_address(value):
    try:
        address = ipaddress.IPv4Address(str(value))
    except ValueError:
        return False
    return any(address in network for network in NETWORKS)


def discover():
    """Only listen for Blackmagic service announcements. Never select a device automatically."""
    from zeroconf import IPVersion, ServiceBrowser, Zeroconf
    found = {}

    class Listener:
        def add_service(self, zc, kind, name):
            info = zc.get_service_info(kind, name, timeout=1200)
            if not info:
                return
            model = info.properties.get(b'model') or b''
            label = name.removesuffix('.' + kind)
            description = (label + ' ' + model.decode(errors='replace')).strip()
            for address in info.parsed_addresses(IPVersion.V4Only):
                if local_address(address):
                    found[address] = description

        update_service = add_service

        def remove_service(self, zc, kind, name):
            pass

    with Zeroconf(ip_version=IPVersion.V4Only) as zc:
        browser = ServiceBrowser(zc, '_blackmagic._tcp.local.', Listener())
        try:
            time.sleep(3)
        finally:
            browser.cancel()
    return [{'ip': ip, 'name': name} for ip, name in sorted(found.items())]


def new_device():
    from PyATEMMax import ATEMMax

    class Device(ATEMMax):
        # PyATEMMax 1.0b9 shares packet buffers between ACKs and commands.
        # Serialize each nonblocking protocol iteration with reads and writes.
        def __init__(self):
            self.io = threading.RLock()
            self.generation = 0
            super().__init__()

        def _runLoop(self, delayTime=0):
            with self.io:
                return super()._runLoop(delayTime)

        def _connect(self):
            self.generation += 1
            # The library keeps the prior state objects on reconnect.
            self.programInput[0].videoSource = None
            self.previewInput[0].videoSource = None
            self.transition[0].style = None
            self.transition[0].styleNext = None
            return super()._connect()

    return Device()


class Switcher:
    def __init__(self, factory=new_device):
        self.factory = factory
        self.lock = threading.RLock()
        self.ip = ''
        self.device = None
        self.previous = None
        self.pending = None
        self.retry_after = 0
        self.rotation = None
        self.deadline = 0
        self.plan = None
        self.worker = None
        self.notice = ''

    def configure(self, ip):
        with self.lock:
            if ip != self.ip:
                self.close()
                self.ip = ip
                self.retry_after = 0
            if not ip or time.monotonic() < self.retry_after:
                return
            if self.device and self.device._commsThread.is_alive():
                return
            self.close()
            self.retry_after = time.monotonic() + 5
            try:
                self.device = self.factory()
                self.device.connect(ip, connTimeout=3)
            except Exception:
                LOG.exception('ATEM connection failed')
                self.close()

    def close(self):
        with self.lock:
            self.stop_rotation()
            old, self.device = self.device, None
            self.previous = self.pending = None
            if old:
                old.disconnect()

    def _read(self, d):
        pgm = getattr(d.programInput[0].videoSource, 'value', None)
        pvw = getattr(d.previewInput[0].videoSource, 'value', None)
        if not d.connected or pgm is None or pvw is None or not d._commsThread.is_alive():
            self.previous = self.pending = None
            return dict(connected=False, status='Connecting')
        transition = d.transition[0]
        style = getattr(transition.styleNext, 'value', None)
        if style is None:
            style = getattr(transition.style, 'value', None)
        fade = d.fadeToBlack[0].state
        moving = bool(transition.inTransition or fade.inTransition)
        signature = (d.generation, pgm, pvw, style, moving, fade.fullyBlack)
        if signature != self.previous:
            self.previous = signature
            self.revision = secrets.token_hex(12)
        now = time.monotonic()
        if self.pending:
            field, expected, deadline = self.pending
            actual = dict(program=pgm, preview=pvw, style=style)[field]
            if actual == expected or moving or now >= deadline:
                self.pending = None
        return dict(connected=True, status='Connected', model=d.atemModel,
                    program=pgm, preview=pvw, style=style, moving=moving,
                    black=fade.fullyBlack, revision=self.revision, pending=bool(self.pending),
                    labels=[d.inputProperties[i].longName or f'Camera {i}' for i in range(1, 5)])

    def _snapshot(self):
        with self.lock:
            if not self.ip:
                return dict(connected=False, status='Setup needed')
            if not self.device:
                return dict(connected=False, status='Unavailable')
            with self.device.io:
                return self._read(self.device)

    def _send(self, data):
        action, value = data.get('action'), data.get('input')
        if action in ('preview', 'program', 'style'):
            valid = range(4) if action == 'style' else range(1, 5)
            if type(value) is not int or value not in valid:
                return {'error': 'Invalid selection'}, 400
        elif action not in ('cut', 'auto'):
            return {'error': 'Unknown command'}, 400
        with self.lock:
            d = self.device
            if not d:
                return {'error': 'ATEM offline'}, 503
            with d.io:
                state = self._read(d)
                if not state['connected']:
                    return {'error': 'ATEM offline'}, 503
                if state['revision'] != data.get('revision') or state['pending'] or state['moving']:
                    return {'error': 'Switcher changed. Check the current selection.'}, 409
                field, target = (('program', state['preview']) if action in ('cut', 'auto')
                                 else (action, value))
                if state[field] == target and action not in ('cut', 'auto'):
                    return state, 200
                try:
                    if action == 'cut':
                        d.execCutME(0)
                    elif action == 'auto':
                        d.execAutoME(0)
                    elif action == 'style':
                        d.setTransitionStyle(0, value)
                    elif action == 'program':
                        d.setProgramInputVideoSource(0, value)
                    else:
                        d.setPreviewInputVideoSource(0, value)
                except Exception:
                    LOG.exception('ATEM command failed')
                    return {'error': 'Command failed. Check the switcher.'}, 503
                self.pending = (field, target, time.monotonic() + 1.5)
                self.revision = secrets.token_hex(12)
                return self._read(d), 202

    def state(self):
        with self.lock:
            result = self._snapshot()
            result.update(rotation=self.rotation, notice=self.notice,
                          remaining=max(0, int(self.deadline - time.monotonic() + .999)))
            if self.plan:
                result['pending'] = True
            return result

    def stop_rotation(self, reason=''):
        with self.lock:
            self.rotation = None
            self.deadline = 0
            self.plan = None
            self.notice = reason

    def command(self, data, seconds=None):
        with self.lock:
            action = data.get('action')
            if action == 'stop':
                self.stop_rotation()
                return self.state(), 200
            if action not in ('rotate', 'take'):
                if self.plan:
                    return {'error':'Switch in progress'}, 409
                result, code = self._send(data)
                if code < 300:
                    self.stop_rotation()
                    return self.state(), code
                return result, code

            state = self.state()
            if not state['connected']:
                return {'error':'ATEM offline'}, 503
            if (state['pending'] or state['moving'] or state['black']
                    or data.get('revision') != state['revision']):
                return {'error':'Check the current switcher state.'}, 409
            if action == 'rotate':
                mode = data.get('mode')
                if mode not in ('cut','auto') or self.rotation or not seconds:
                    return {'error':'Check rotation settings.'}, 409
                self.rotation = dict(mode=mode, seconds=seconds)
                self._hold(state)
            else:
                target = data.get('input')
                if type(target) is not int or target not in range(1,5):
                    return {'error':'Invalid camera'}, 400
                self.stop_rotation()
                if target != state['program']:
                    try:
                        self._switch(state, target, 'auto')
                    except RuntimeError as exc:
                        return {'error': str(exc)}, 409
            self.notice = ''
            if not self.worker or not self.worker.is_alive():
                self.worker = threading.Thread(target=self._run, daemon=True)
                self.worker.start()
            return self.state(), 202

    def _hold(self, state):
        self.anchor = state['revision']
        n = state['program']
        duration = self.rotation['seconds'][n-1] if n in range(1,5) else 0
        self.deadline = time.monotonic() + duration

    def _switch(self, state, target, mode):
        # Confirm preview before triggering Auto. Never take an unconfirmed source.
        action = 'program' if mode == 'cut' else 'preview'
        result, code = self._send(dict(action=action, input=target, revision=state['revision']))
        if code >= 300:
            raise RuntimeError(result['error'])
        self.deadline = 0
        self.plan = (action, target, state, self.device.generation, time.monotonic()+2)

    def _run(self):
        while True:
            with self.lock:
                if not self.rotation and not self.plan:
                    self.worker = None
                    return
                try:
                    self._tick()
                except Exception:
                    LOG.exception('Camera sequence interrupted')
                    self.stop_rotation('Switch interrupted. Check the switcher.')
            time.sleep(.05)

    def _tick(self):
        s = self._snapshot()
        now = time.monotonic()
        if not s['connected'] or s['black']:
            self.stop_rotation('Automation stopped. Check the switcher.')
            return
        if not self.plan:
            if self.anchor != s['revision']:
                self.stop_rotation('Rotation stopped by switcher change.')
            elif now >= self.deadline:
                enabled = [i for i,t in enumerate(self.rotation['seconds'],1) if t]
                target = next((i for i in enabled if i > s['program']), enabled[0])
                self._switch(s, target, self.rotation['mode'])
            return
        action, target, before, generation, limit = self.plan
        if (self.device.generation != generation or s['style'] != before['style']
                or now >= limit or s['program'] not in (before['program'],target)):
            self.stop_rotation('Switch interrupted. Check the switcher.')
            return
        if action == 'preview':
            if s['moving'] or s['program'] != before['program'] or s['preview'] not in (before['preview'],target):
                self.stop_rotation('Preview changed. Auto cancelled.')
            elif s['preview'] == target:
                result, code = self._send(dict(action='auto', revision=s['revision']))
                if code >= 300:
                    raise RuntimeError(result['error'])
                self.plan = ('auto',target,before,generation,now+30)
        elif not s['moving'] and s['program'] == target:
            self.plan = None
            if self.rotation:
                self._hold(s)
        elif not s['moving'] and not s['pending']:
            self.stop_rotation('Switch not confirmed. Automation stopped.')
