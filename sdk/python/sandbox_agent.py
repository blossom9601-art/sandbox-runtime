# SPDX-License-Identifier: Apache-2.0
"""Owner-scoped Sandbox Runtime client. Linux, Python 3.9+, standard library only."""
import http.client
import json
import os
import re
import socket
import stat
import struct
import sys
import uuid

_MAX = 8 * 1024 * 1024


class AgentError(Exception):
    def __init__(self, code, status=0):
        super().__init__(code)
        self.code = code
        self.status = status


def _check(path):
    try:
        parent = os.path.dirname(path)
        if (sys.platform == 'linux' and os.getuid() == os.geteuid() != 0 and
                os.path.realpath(path) == path and os.path.basename(path) == 'agent-v1.sock'
                and len(os.fsencode(path)) < 104):
            root, sock = os.lstat(parent), os.lstat(path)
            if (stat.S_ISSOCK(sock.st_mode) and stat.S_ISDIR(root.st_mode)
                    and root.st_uid == sock.st_uid == os.geteuid()
                    and stat.S_IMODE(sock.st_mode) == 0o600 and stat.S_IMODE(root.st_mode) == 0o700):
                return
    except (TypeError, ValueError, OSError):
        pass
    raise AgentError('UNSAFE_ENDPOINT')


class _Local(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=120)
        self.path = path

    def connect(self):
        _check(self.path)
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            conn.settimeout(self.timeout)
            conn.connect(self.path)
            cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('iII'))
            if struct.unpack('iII', cred)[1] != os.getuid():
                raise AgentError('UNSAFE_ENDPOINT')
            self.sock = conn
        except BaseException:
            conn.close()
            raise


def _id(value):
    if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', value):
        raise AgentError('INVALID_REQUEST_ID')
    return value


def job(*, language, program, **options):
    options.setdefault('requestId', str(uuid.uuid4()))
    _id(options['requestId'])
    return dict(options, language=language, program=program)


def _cursor(value):
    if type(value) is not int or not 0 <= value <= 9007199254740991:
        raise AgentError('INVALID_CURSOR')
    return str(value)


class Agent:
    def __init__(self, path):
        self._path = os.fspath(path)
        _check(self._path)

    def _call(self, route, body=None):
        data = None
        headers = {'Host': 'localhost', 'Connection': 'close'}
        if body is not None:
            data = json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf8')
            if len(data) > 2097152:
                raise AgentError('REQUEST_TOO_LARGE')
            headers['Content-Type'] = 'application/json'
        httpc = _Local(self._path)
        try:
            httpc.request('GET' if data is None else 'POST', '/v1/agent/' + route, data, headers)
            res = httpc.getresponse()
            raw = res.read(_MAX + 1)
            if len(raw) > _MAX:
                raise AgentError('RESPONSE_TOO_LARGE')
            if res.getheader('Content-Type') != 'application/json':
                raise AgentError('INVALID_RESPONSE', res.status)
            reply = json.loads(raw.decode('utf8'))
            if not isinstance(reply, dict):
                raise AgentError('INVALID_RESPONSE', res.status)
            if res.status in (200, 202) or (route == 'runs' and res.status in (403, 422, 503) and 'receipt' in reply):
                if route == 'runs':
                    r = reply.get('receipt')
                    if (not isinstance(r, dict) or r.get('schema') != 'sandbox.agent.receipt/v1'
                            or r.get('requestId') != body['requestId']):
                        raise AgentError('INVALID_RESPONSE', res.status)
                return reply
            error = reply.get('error')
            if not isinstance(error, str) or not re.fullmatch('[A-Z_0-9]{2,64}', error):
                error = 'REQUEST_FAILED'
            raise AgentError(error, res.status)
        except (http.client.HTTPException, OSError):
            raise AgentError('TRANSPORT_ERROR') from None
        except (ValueError, RecursionError):
            raise AgentError('INVALID_RESPONSE') from None
        finally:
            httpc.close()

    def identity(self):
        return self._call('identity')

    def profiles(self):
        return self._call('profiles')

    def plan(self, body):
        return self._call('plan', body)

    def run(self, body):
        _id(body.get('requestId'))
        return self._call('runs', body)

    def receipt(self, request_id):
        return self._call('receipts/' + _id(request_id))

    def receipts(self, before=None):
        return self._call('receipts' if before is None else 'receipts?before=' + _cursor(before))

    def audit(self, after=0):
        return self._call('audit?after=' + _cursor(after))

    def report(self, after=0):
        return self._call('report?after=' + _cursor(after))
