"""Run the local pages and API with synthetic accounts and no external requests."""

import asyncio
from contextlib import contextmanager
from pathlib import Path
import tempfile
import threading
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
from playwright.async_api import async_playwright, expect

from check_relay_login import Client, PASSWORD, Receiver, SECRET, auth_url
from local_tool import parse_line
from relay_desk import RelayDesk
from relay_login import LoginError
from relay_sites import RelaySiteStore
from web_tool import create_app


ORIGIN = 'http://127.0.0.1:5033'
NEW_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
LEGACY_ROTATION = 'legacy-rotation@example.test'
LEGACY_RELAY = 'legacy-relay@example.test'
ROTATION_EMAILS = [f'rotation-{number}@example.test' for number in range(1, 5)]
RELAY_EMAILS = [f'login-{number}@example.test' for number in range(1, 7)]


def account_lines(emails):
    return '\n'.join(f'{email}----{PASSWORD}----{SECRET}' for email in emails)


class Tasks:
    def __init__(self, emails):
        self.release = {email: threading.Event() for email in emails}
        self.started = []
        self.lock = threading.Lock()
        self.active = 0
        self.peak = 0

    @contextmanager
    def run(self, email):
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
            self.started.append(email)
        try:
            yield
        finally:
            with self.lock:
                self.active -= 1

    def unblock_all(self):
        for gate in self.release.values():
            gate.set()


class RelayClient(Client):
    def __init__(self):
        super().__init__()
        self.first_wave = threading.Barrier(3, timeout=8)
        self.lock = threading.Lock()

    def authorize(self, **_):
        with self.lock:
            self.authorized += 1
            number = self.authorized
        if number <= 3:
            self.first_wave.wait()
        return {'auth_url': auth_url(number), 'session_id': f'mock-session-{number}'}

    def exchange(self, session_id, code, state, **kw):
        assert state.removeprefix('mock-state-') == session_id.removeprefix('mock-session-')
        return super().exchange(session_id, code, state, **kw)


async def check_rotation(page, rotation, submissions, set_legacy):
    concurrency = page.locator('#taskConcurrency')
    start = page.locator('#startButton')
    accounts = page.locator('#accountInput')
    await page.goto(ORIGIN + '/')
    await expect(concurrency).to_be_disabled()
    await accounts.fill(account_lines([LEGACY_ROTATION]))
    await start.click()
    await expect(page.locator('#countSuccess')).to_have_text('1')
    assert submissions == [None]

    set_legacy(False)
    await page.reload()
    await expect(concurrency).to_be_enabled()
    await expect(concurrency).to_have_value('3')
    await concurrency.fill('2')
    await accounts.fill(account_lines(ROTATION_EMAILS))
    await start.click()
    running = page.locator('#batchRows .badge.running')
    await expect(running).to_have_count(2, timeout=10000)
    assert submissions == [None, 2]
    rotation.release[ROTATION_EMAILS[1]].set()
    next_row = page.locator('#batchRows tr').filter(has_text=ROTATION_EMAILS[2])
    await expect(next_row.locator('.badge.running')).to_have_count(1, timeout=10000)
    await expect(running).to_have_count(2, timeout=10000)
    rotation.unblock_all()
    await expect(page.locator('#countSuccess')).to_have_text('3', timeout=10000)
    await expect(page.locator('#countError')).to_have_text('1')
    await expect(concurrency).to_be_enabled()
    assert sorted(rotation.started) == sorted([LEGACY_ROTATION, *ROTATION_EMAILS])
    assert rotation.peak == 2
    await page.locator('#batchResultsButton').click()
    await expect(page.locator('#resultSummary')).to_have_text('已读取本批 3 条成功结果')
    exported = await page.locator('#resultInput').input_value()
    result_emails = [line.split('----')[0] for line in exported.splitlines()]
    assert result_emails == [ROTATION_EMAILS[index] for index in (0, 2, 3)]
    await page.reload()
    await expect(concurrency).to_have_value('2')
    print('PASS 2FA UI/API: 2 workers, an error frees a slot, choice survives reload, legacy request works')


async def connect_relay(page):
    await expect(page.locator('#relayConnect')).to_be_enabled()
    await page.locator('#relayBaseUrl').fill('https://relay.example.test')
    await page.locator('#relayAdminKey').fill('mock-admin')
    await page.locator('#relayRememberSite').uncheck()
    await page.locator('#relayConnect').click()
    await expect(page.locator('#relayConnectionBadge')).to_have_text('已连接')


async def check_relay(page, login, client, submissions, set_legacy):
    await page.goto(ORIGIN + '/#relay')
    await connect_relay(page)
    concurrency = page.locator('#relayTaskConcurrency')
    emails = page.locator('#relayEmails')
    start = page.locator('#relayImportStart')
    await concurrency.fill('3')
    await emails.fill(account_lines(RELAY_EMAILS))
    await start.click()

    def row(index):
        return page.locator('#relayRows tr').filter(has_text=RELAY_EMAILS[index])

    async def status(index, label):
        await expect(row(index).locator('.badge')).to_have_text(label, timeout=12000)

    await status(0, '等待补充操作')
    await status(1, '自动登录中')
    await status(2, '自动登录中')
    await status(3, '已排队')
    login.release[RELAY_EMAILS[1]].set()
    await status(1, '成功')
    await status(3, '自动登录中')
    login.release[RELAY_EMAILS[2]].set()
    await status(2, '失败')
    await status(4, '自动登录中')
    await status(0, '等待补充操作')
    await status(5, '已排队')

    await page.locator('#relayStopBatch').click()
    await row(3).get_by_role('button', name='查看授权步骤').click()
    await expect(page.locator('#relayActiveEmail')).to_have_text(RELAY_EMAILS[3])
    await row(0).get_by_role('button', name='查看授权步骤').click()
    await expect(page.locator('#relayActiveEmail')).to_have_text(RELAY_EMAILS[0])
    await page.locator('#relayCancel').click()

    await status(0, '已取消')
    login.unblock_all()
    await status(3, '成功')
    await status(4, '成功')
    await status(5, '待授权')
    assert login.peak == 3 and sorted(login.started) == sorted(RELAY_EMAILS[:5])
    assert sorted(account for account, _, _ in client.created) == sorted(RELAY_EMAILS[index] for index in (1, 3, 4))
    assert all(email != RELAY_EMAILS[5] for email, _, _ in submissions)
    assert sorted(email for email, limit, code in submissions if limit == 3 and code == 200) == sorted(RELAY_EMAILS[:5])
    assert await emails.input_value() == ''

    set_legacy(True)
    await page.reload()
    await connect_relay(page)
    await expect(concurrency).to_be_disabled()
    await emails.fill(account_lines([LEGACY_RELAY]))
    await start.click()
    await expect(page.locator('#relayRows .badge')).to_have_text('成功', timeout=10000)
    assert submissions[-1] == (LEGACY_RELAY, None, 200)
    print('PASS relay UI/API: parallel authorization, independent rows, refill, cancel, stop, and legacy mode')


async def main():
    rotation = Tasks(ROTATION_EMAILS)
    login = Tasks(RELAY_EMAILS)
    relay_client = RelayClient()

    async def rotate(line, **_):
        email, password, _ = parse_line(line)
        with rotation.run(email):
            if email != LEGACY_ROTATION:
                assert await asyncio.to_thread(rotation.release[email].wait, 12)
            if email == ROTATION_EMAILS[1]:
                return {'ok': False, 'stage': 'initialized', 'error': '模拟更换失败'}
            return {'ok': True, 'stage': 'verified', 'line': '----'.join((email, password, NEW_SECRET))}

    async def sign_in(url, email, password, secret, *, on_progress, on_callback, cancelled, **_):
        assert password == PASSWORD and secret == SECRET
        with login.run(email):
            if email == RELAY_EMAILS[0]:
                on_progress('waiting_user', '模拟额外确认')
            else:
                on_progress('password', '模拟登录')
            if email != LEGACY_RELAY:
                while not cancelled.is_set() and not login.release[email].is_set():
                    await asyncio.sleep(0.02)
            if cancelled.is_set():
                return
            if email == RELAY_EMAILS[2]:
                raise LoginError('模拟登录失败')
            state = parse_qs(urlsplit(url).query)['state'][0]
            callback = 'http://localhost:1455/auth/callback?' + urlencode({'state': state, 'code': email})
            return on_callback(callback)

    with tempfile.TemporaryDirectory(prefix='task-concurrency-web-') as folder:
        root = Path(folder)
        desk = RelayDesk(client_factory=lambda *_: relay_client, receiver_factory=Receiver,
                         login_runner=sign_in, site_store=RelaySiteStore(root / 'sites.dpapi'))
        app = create_app(runner=rotate, history_path=root / 'history.dpapi', checkpoint_dir=root / 'private',
                         result_path=root / 'result.txt', relay_desk=desk)
        transport = httpx.ASGITransport(app=app)
        async with app.router.lifespan_context(app), httpx.AsyncClient(transport=transport, base_url=ORIGIN) as api, async_playwright() as driver:
            browser = await driver.chromium.launch(channel='chrome', headless=True)
            context = await browser.new_context(viewport={'width': 1280, 'height': 1000}, service_workers='block')
            errors, batch_submissions, relay_submissions = [], [], []
            legacy = True

            def set_legacy(value):
                nonlocal legacy
                legacy = value

            async def intercept(route):
                request = route.request
                url = urlsplit(request.url)
                if f'{url.scheme}://{url.netloc}' != ORIGIN:
                    errors.append('unexpected external request')
                    return await route.abort()
                response = await api.request(request.method, request.url, headers=await request.all_headers(),
                                             content=request.post_data_buffer)
                if url.path == '/api/bootstrap' and legacy:
                    data = response.json()
                    data.pop('task_concurrency_version')
                    return await route.fulfill(status=response.status_code, json=data)
                if request.method == 'POST' and url.path == '/api/batches':
                    batch_submissions.append(request.post_data_json.get('task_concurrency'))
                if request.method == 'POST' and url.path == '/api/relay/start':
                    data = request.post_data_json
                    relay_submissions.append((data['email'], data.get('task_concurrency'), response.status_code))
                headers = {key: value for key, value in response.headers.items()
                           if key not in ('content-length', 'content-encoding', 'transfer-encoding')}
                await route.fulfill(status=response.status_code, headers=headers, body=response.content)

            await context.route('**/*', intercept)
            page = await context.new_page()
            page.on('pageerror', lambda _: errors.append('unexpected page error'))
            try:
                await check_rotation(page, rotation, batch_submissions, set_legacy)
                await check_relay(page, login, relay_client, relay_submissions, set_legacy)
                assert not errors, errors
            finally:
                rotation.unblock_all()
                login.unblock_all()
                await browser.close()


if __name__ == '__main__':
    asyncio.run(main())
