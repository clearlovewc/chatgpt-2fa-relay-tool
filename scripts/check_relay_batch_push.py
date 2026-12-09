"""Focused relay push checks with synthetic accounts and a stub relay."""
import asyncio
from pathlib import Path
import sys
import threading
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from relay_admin import RelayError
from relay_batch_push import RelayBatchPush
from relay_desk import DeskError, RelayDesk
from scripts.check_relay_login import Client, PASSWORD, Receiver, SECRET, simulated_login


SITE_URL = 'https://relay.example.test'
SETTINGS = {'group_ids': [1], 'priority': 7, 'notes': 'synthetic relay settings'}
LINE = '----'.join(('member@example.test', PASSWORD, SECRET))


class SiteStore:
    def __init__(self):
        self.sites = [{'id': 'fixture', 'base_url': SITE_URL}]

    def list_sites(self):
        return {'sites': self.sites}

    def delete_site(self, site_id):
        self.sites = [site for site in self.sites if site['id'] != site_id]
        return self.list_sites()


def desk_for(client, runner=simulated_login):
    return RelayDesk(client_factory=lambda *_: client, receiver_factory=Receiver,
                     login_runner=runner, site_store=SiteStore())


def check_connection():
    client = Client()
    desk = desk_for(client)
    push = RelayBatchPush(desk)
    try:
        with patch('relay_desk.monotonic', return_value=0) as clock:
            connection = desk.connect(SITE_URL, 'offline-admin')['connection_id']
            config = push.prepare(connection, SETTINGS)
            assert config['settings'] == SETTINGS and config['settings'] is not SETTINGS
            assert client.authorized == 0
            try:
                push.prepare(connection, {'priority': False})
            except DeskError as exc:
                assert exc.status == 422
            else:
                raise AssertionError('Invalid relay settings were accepted')
            with push.hold(config, 'fixture'):
                clock.return_value = 3600
                assert desk.connection_key(connection) == config['site_key']
                for remove in (lambda: desk.disconnect(connection), lambda: desk.delete_site('fixture')):
                    try:
                        remove()
                    except DeskError as exc:
                        assert exc.outcome == 'busy'
                    else:
                        raise AssertionError('A held push connection or site was removed')
            assert desk.disconnect(connection)['ok']
            assert desk.delete_site('fixture')['sites'] == []
    finally:
        desk.close()


async def check_results():
    for mode, status, count in (('new', 'success', 1), ('exists', 'already_exists', 0),
                                ('write_failed', 'unknown', 1), ('save_failed', 'failed', 0)):
        updates = []

        class FixtureClient(Client):
            def create_configured(self, email, settings, credentials):
                assert {'write_started': True} in updates
                assert all(settings[key] == value for key, value in SETTINGS.items())
                return super().create_configured(email, settings, credentials)

            def verify_configured(self, *args):
                if mode == 'write_failed':
                    raise RelayError(502, 'synthetic readback failure')

        def progress(delta):
            assert set(delta) <= {'status', 'message', 'account_id', 'write_started'}
            if delta.get('write_started') and mode == 'save_failed':
                raise OSError('synthetic storage failure')
            updates.append(delta)

        client = FixtureClient()
        client.outcome = mode
        desk = desk_for(client)
        push = RelayBatchPush(desk)
        try:
            connection = desk.connect(SITE_URL, 'offline-admin')['connection_id']
            config = push.prepare(connection, SETTINGS)
            with push.hold(config, 'fixture'):
                result = await push.run(LINE, config, task_concurrency=1, progress=progress, stopped=lambda: False)
            assert result['status'] == status, result
            assert result['write_started'] is bool(count)
            assert len(client.created) == count
            assert all(value not in repr((updates, result)) for value in (PASSWORD, SECRET, connection, 'https://'))
        finally:
            desk.close()


async def check_stop():
    for writing in (False, True):
        entered = threading.Event()
        release = threading.Event()
        stopped = threading.Event()

        class FixtureClient(Client):
            def verify_configured(self, *args):
                entered.set()
                assert release.wait(2), 'Simulation never released the readback'

        async def login(url, email, password, secret, *, on_progress, on_callback, cancelled, **kwargs):
            if writing:
                return await simulated_login(url, email, password, secret, on_progress=on_progress,
                                             on_callback=on_callback, cancelled=cancelled, **kwargs)
            entered.set()
            while not cancelled.is_set():
                await asyncio.sleep(0.01)

        client = FixtureClient()
        desk = desk_for(client, runner=login)
        push = RelayBatchPush(desk)
        try:
            connection = desk.connect(SITE_URL, 'offline-admin')['connection_id']
            config = push.prepare(connection, SETTINGS)
            with push.hold(config, 'fixture'):
                running = asyncio.create_task(push.run(LINE, config, task_concurrency=1,
                                                       progress=lambda _delta: None, stopped=stopped.is_set))
                assert await asyncio.to_thread(entered.wait, 2)
                stopped.set()
                if writing:
                    await asyncio.sleep(0.3)
                    assert not running.done(), 'A write already in progress must finish its readback'
                    release.set()
                result = await asyncio.wait_for(running, timeout=2)
            assert result['status'] == ('success' if writing else 'interrupted'), result
            assert len(client.created) == int(writing)
        finally:
            release.set()
            desk.close()


async def main():
    check_connection()
    await check_results()
    await check_stop()
    print('PASS: relay batch push validates and holds the chosen site, preserves settings, prevents duplicate writes, records intent and drains an active write')


if __name__ == '__main__':
    asyncio.run(main())
