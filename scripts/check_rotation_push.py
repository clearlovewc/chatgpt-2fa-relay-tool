"""Check rotation and relay push through the local API with synthetic accounts."""
from __future__ import annotations

import asyncio
from collections import Counter
from contextlib import asynccontextmanager
import hashlib
from pathlib import Path
import tempfile
import threading
import time
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

from check_relay_login import CATALOG, Client, PASSWORD, Receiver, SECRET, auth_url
from local_tool import parse_line
from private_state import save_private_state
from relay_admin import RelayError
from relay_desk import RelayDesk
from relay_login import LoginError
from relay_options import normalize_settings
from relay_sites import RelaySiteStore
from web_tool import BASE_URL, create_app


SITE = 'https://relay.example.test'
OTHER_SITE = 'https://different-relay.example.test'
NEW_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
SETTINGS = {
    'group_ids': [1], 'concurrency': 19, 'priority': 4, 'rate_multiplier': 0.75,
    'notes': 'Fixture batch options', 'model_mode': 'whitelist',
    'allowed_models': ['fixture-model'], 'expected_workspace_id': 'team-one',
}
REPEAT = 'repeat@example.test'
SUCCESS = 'success@example.test'
PUSH_FAILED = 'push-failed@example.test'
ROTATION_FAILED = 'rotation-failed@example.test'
UNKNOWN = 'unknown@example.test'
CLEANUP = 'cleanup@example.test'
RECOVERED = 'recovered@example.test'


def account_line(email, secret=SECRET):
    return '----'.join((email, PASSWORD, secret))


class FixtureClient(Client):
    def __init__(self, fixture):
        super().__init__()
        self.fixture = fixture
        self.lock = threading.Lock()

    def authorize(self, **_):
        with self.lock:
            self.authorized += 1
            number = self.authorized
        return {'auth_url': auth_url(number), 'session_id': f'fixture-session-{number}'}

    def create_configured(self, email, settings, credentials):
        record = self.fixture.record(email)
        assert record['relay_push']['write_started'] is True, 'Create preceded saved write intent'
        assert settings == normalize_settings(SETTINGS, CATALOG), 'Original relay settings were not used'
        return super().create_configured(email, settings, credentials)

    def verify_configured(self, account_id, email, settings, credentials):
        if email == UNKNOWN:
            raise RelayError(502, 'Synthetic readback unavailable')


class Fixture:
    def __init__(self, root):
        self.root = root
        self.client = FixtureClient(self)
        self.rotations = Counter()
        self.logins = Counter()
        self.login_pair = threading.Barrier(2, timeout=4)
        self.login_overlap = False
        self.complete_cleanup = False

    def record(self, email):
        records = self.app.state.manager.store.read()['records']
        return next(record for record in reversed(records) if record['email'] == email)

    async def rotate(self, line, **_):
        email, _, _ = parse_line(line)
        self.rotations[email] += 1
        if email == ROTATION_FAILED:
            return {'ok': False, 'stage': 'initialized', 'error': 'Synthetic rotation failure'}
        if email == CLEANUP and not self.complete_cleanup:
            return {'ok': False, 'stage': 'sessions_pending', 'error': 'Synthetic cleanup pending'}
        return {'ok': True, 'stage': 'verified', 'line': account_line(email, NEW_SECRET),
                'sessions_cleanup': {'current_preserved': True, 'remaining': 0, 'revoked': 1}}

    async def sign_in(self, url, email, password, secret, *, on_callback, cancelled, **_):
        assert password == PASSWORD and secret == NEW_SECRET, 'Login did not use the verified new key'
        saved = self.record(email)
        assert saved['status'] == 'success' and saved['result_line'] == account_line(email, NEW_SECRET)
        with self.client.lock:
            self.logins[email] += 1
        if email in {SUCCESS, PUSH_FAILED}:
            await asyncio.to_thread(self.login_pair.wait)
            self.login_overlap = True
        if email == PUSH_FAILED:
            raise LoginError('Synthetic login failure')
        assert not cancelled.is_set()
        state = parse_qs(urlsplit(url).query)['state'][0]
        callback = 'http://localhost:1455/auth/callback?' + urlencode({'state': state, 'code': email})
        return on_callback(callback)

    @asynccontextmanager
    async def api(self):
        desk = RelayDesk(client_factory=lambda *_: self.client, receiver_factory=Receiver,
                         login_runner=self.sign_in, site_store=RelaySiteStore(self.root / 'sites.dpapi'))
        self.app = create_app(runner=self.rotate, history_path=self.root / 'history.dpapi',
                              checkpoint_dir=self.root / 'checkpoints', result_path=self.root / 'result.txt',
                              relay_desk=desk)
        transport = httpx.ASGITransport(app=self.app)
        async with self.app.router.lifespan_context(self.app), httpx.AsyncClient(
            transport=transport, base_url=BASE_URL, headers={'Origin': BASE_URL},
        ) as api:
            bootstrap = await api.get('/api/bootstrap')
            bootstrap.raise_for_status()
            assert bootstrap.json()['auto_push_relay_version'] == 1
            api.headers['X-Local-Token'] = bootstrap.json()['token']
            yield api

    async def wait_batch(self, api, status):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            response = await api.get('/api/batch')
            response.raise_for_status()
            batch = response.json()['batch']
            if batch and batch['status'] == status and not self.app.state.manager.is_active():
                return batch
            await asyncio.sleep(0.02)
        raise AssertionError(f'Batch did not settle in expected status {status}')


async def connect(api, site=SITE):
    response = await api.post('/api/relay/connect', json={'base_url': site, 'admin_key': 'fixture-admin-key'})
    response.raise_for_status()
    return response.json()['connection_id']


def submit_payload(*emails, connection=None, **options):
    payload = {'lines': '\n'.join(account_line(email) for email in emails), **options}
    if connection is not None:
        payload.update(auto_push_relay=True, relay_push={'connection_id': connection, 'settings': SETTINGS})
    return payload


async def push_outcomes(fixture):
    async with fixture.api() as api:
        invalid = await api.post('/api/batches', json=submit_payload(SUCCESS, auto_push_relay=True))
        assert invalid.status_code == 422
        assert (await api.get('/api/batch')).json()['batch'] is None
        assert not fixture.rotations

        off = await api.post('/api/batches', json=submit_payload(REPEAT))
        assert off.status_code == 202
        batch = await fixture.wait_batch(api, 'completed')
        assert batch['auto_push_relay'] is False and 'relay_push' not in batch['items'][0]
        assert fixture.client.authorized == 0

        cid = await connect(api)
        payload = submit_payload(SUCCESS, PUSH_FAILED, ROTATION_FAILED, UNKNOWN, REPEAT,
                                 connection=cid, task_concurrency=2)
        response = await api.post('/api/batches', json=payload)
        assert response.status_code == 202
        batch = await fixture.wait_batch(api, 'waiting_confirmation')
        rows = {row['email']: row for row in batch['items']}
        assert batch['auto_push_relay'] is True and fixture.login_overlap
        for email, status in ((SUCCESS, 'success'), (PUSH_FAILED, 'failed'), (UNKNOWN, 'unknown')):
            row = rows[email]
            assert row['status'] == 'success' and row['has_result']
            assert row['relay_push']['status'] == status
            assert set(row['relay_push']) <= {'status', 'message', 'account_id'}
        assert rows[ROTATION_FAILED]['status'] == 'error' and 'relay_push' not in rows[ROTATION_FAILED]
        assert rows[REPEAT]['status'] == 'waiting_confirmation' and 'relay_push' not in rows[REPEAT]
        assert fixture.logins == Counter({SUCCESS: 1, PUSH_FAILED: 1, UNKNOWN: 1})
        assert Counter(email for email, _, _ in fixture.client.created) == Counter({SUCCESS: 1, UNKNOWN: 1})

        snapshot = await api.get('/api/batch')
        assert all(value not in snapshot.text for value in (PASSWORD, SECRET, NEW_SECRET, cid, 'fixture-admin-key'))
        saved = (await api.get(f"/api/batches/{batch['id']}/results")).json()
        assert saved['count'] == 3
        assert set(saved['line'].splitlines()) == {account_line(email, NEW_SECRET) for email in fixture.logins}
        skipped = await api.post(f"/api/batches/{batch['id']}/skip", json={'record_ids': [rows[REPEAT]['id']]})
        skipped.raise_for_status()
        await fixture.wait_batch(api, 'completed')
    print('PASS: configuration, default off, verified new key, exact settings, concurrent logins and independent outcomes')


async def cleanup_gate(fixture):
    async with fixture.api() as api:
        cid = await connect(api)
        response = await api.post('/api/batches', json=submit_payload(CLEANUP, connection=cid, logout_other_sessions=True))
        assert response.status_code == 202
        batch = await fixture.wait_batch(api, 'interrupted')
        assert batch['items'][0]['stage'] == 'sessions_pending'
        assert CLEANUP not in fixture.logins
        fixture.complete_cleanup = True
        resumed = await api.post(f"/api/batches/{batch['id']}/resume", json={'relay_push': {'connection_id': cid}})
        resumed.raise_for_status()
        finished = await fixture.wait_batch(api, 'completed')
        assert finished['items'][0]['relay_push']['status'] == 'success'
        assert fixture.logins[CLEANUP] == 1
    print('PASS: pending session cleanup gates push until cleanup is confirmed')


async def restart_recovery(fixture):
    async with fixture.api() as api:
        cid = await connect(api)
        manager = fixture.app.state.manager
        with patch.object(manager, '_start_worker'):
            response = await api.post('/api/batches', json=submit_payload(RECOVERED, UNKNOWN, connection=cid))
        assert response.status_code == 202
        batch = response.json()['batch']
        batch_id = batch['id']
        rows = {row['email']: row for row in batch['items']}

        def save_interrupted(data):
            saved = manager._record(data, rows[RECOVERED]['id'])
            saved.update(status='running', stage='activated')
            in_flight = manager._record(data, rows[UNKNOWN]['id'])
            in_flight.update(status='success', stage='verified', result_line=account_line(UNKNOWN, NEW_SECRET),
                             relay_push={'status': 'running', 'write_started': True})

        manager.store.mutate(save_interrupted)
        checkpoint = manager.checkpoint_dir / (hashlib.sha256(RECOVERED.encode()).hexdigest() + '.dpapi')
        save_private_state(checkpoint, {'version': 1, 'email': RECOVERED, 'password': PASSWORD,
                                       'enrollment': {'secret': NEW_SECRET}, 'stage': 'verified',
                                       'operation_id': rows[RECOVERED]['id'], 'updated_at': time.time()})

    async with fixture.api() as api:
        batch = await fixture.wait_batch(api, 'interrupted')
        rows = {row['email']: row for row in batch['items']}
        assert rows[UNKNOWN]['relay_push']['status'] == 'unknown'
        assert rows[RECOVERED]['status'] == 'success' and rows[RECOVERED]['has_result']
        assert not fixture.logins and not fixture.rotations

        wrong = await connect(api, OTHER_SITE)
        resume = f'/api/batches/{batch_id}/resume'
        assert (await api.post(resume, json={'relay_push': {'connection_id': wrong}})).status_code == 409
        assert not fixture.logins and not fixture.rotations

        cid = await connect(api)
        resumed = await api.post(resume, json={'relay_push': {'connection_id': cid}})
        resumed.raise_for_status()
        batch = await fixture.wait_batch(api, 'completed')
        rows = {row['email']: row for row in batch['items']}
        assert rows[RECOVERED]['relay_push']['status'] == 'success'
        assert rows[UNKNOWN]['relay_push']['status'] == 'unknown'
        assert not fixture.rotations
        assert fixture.logins == Counter({RECOVERED: 1})
    print('PASS: restart preserves unknown writes, rejects another site and resumes the verified result')


async def graceful_shutdown_recovery(fixture):
    waiting = threading.Event()

    async def wait_for_verification(_url, _email, _password, _secret, *, cancelled, **_):
        waiting.set()
        while not cancelled.is_set():
            await asyncio.sleep(0.01)

    with patch.object(fixture, 'sign_in', wait_for_verification):
        async with fixture.api() as api:
            cid = await connect(api)
            response = await api.post('/api/batches', json=submit_payload(RECOVERED, connection=cid))
            response.raise_for_status()
            batch_id = response.json()['batch']['id']
            assert await asyncio.to_thread(waiting.wait, 2), 'Push did not reach the simulated login'
            manager = fixture.app.state.manager
            await asyncio.to_thread(manager.close)
            assert manager.snapshot()['status'] == 'interrupted', 'Shutdown before creation must leave a resumable batch'
            assert fixture.rotations == Counter({RECOVERED: 1})
            assert not fixture.client.created

            def save_old_batch_status(data):
                manager._batch(data, batch_id).update(status='completed', finished_at=time.time())

            manager.store.mutate(save_old_batch_status)

    async with fixture.api() as api:
        response = await api.get('/api/batch')
        response.raise_for_status()
        batch = response.json()['batch']
        assert batch['status'] == 'interrupted', 'Restart must recover a batch incorrectly marked completed'
        assert batch['items'][0]['status'] == 'success' and batch['items'][0]['has_result']
        cid = await connect(api)
        resumed = await api.post(f'/api/batches/{batch_id}/resume', json={'relay_push': {'connection_id': cid}})
        resumed.raise_for_status()
        batch = await fixture.wait_batch(api, 'completed')
        assert batch['items'][0]['relay_push']['status'] == 'success'
        assert fixture.rotations == Counter({RECOVERED: 1}) and fixture.logins == Counter({RECOVERED: 1})
        assert [email for email, _, _ in fixture.client.created] == [RECOVERED]
    print('PASS: graceful shutdown before a write leaves the verified account available for push-only recovery')


async def main():
    with tempfile.TemporaryDirectory(prefix='rotation-push-check-') as folder:
        fixture = Fixture(Path(folder))
        await push_outcomes(fixture)
        await cleanup_gate(fixture)
        await restart_recovery(Fixture(Path(folder) / 'recovery'))
        await graceful_shutdown_recovery(Fixture(Path(folder) / 'shutdown'))


if __name__ == '__main__':
    asyncio.run(main())
