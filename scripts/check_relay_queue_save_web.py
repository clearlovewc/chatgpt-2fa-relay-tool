"""Check the relay queue with real local encryption and synthetic logins."""

import asyncio
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch
from urllib.parse import urlsplit

import httpx
from playwright.async_api import async_playwright, expect

from check_relay_login import Client, PASSWORD, Receiver, SECRET, simulated_login
from check_relay_reauth_history import NEW as ROTATED_SECRET, PASSWORD as ROTATED_PASSWORD, record as rotation_record
from check_task_concurrency_web import ORIGIN, RelayClient, account_lines, connect_relay
from history_store import HistoryStore
from relay_desk import RelayDesk
from relay_sites import RelaySiteStore
from web_tool import create_app


SAVED = 'saved@example.test'
PLAIN = 'email-only@example.test'
FAILED = 'disk-failure@example.test'
AUTOMATIC = [f'auto-{number}@example.test' for number in range(1, 4)]
UPDATED_PASSWORD = 'updated-synthetic-password'
ROTATED = 'old-rotation@example.test'
ROTATED_ID = 'offline-old-rotation'


async def check_saved_details(page, context, api):
    boot = (await api.get('/api/bootstrap')).json()
    assert boot['relay_account_result_version'] == 1
    local_headers = {'X-Local-Token': boot['token']}
    import_path = '/api/relay/import-accounts'
    saved_line = account_lines([SAVED])
    imported = await api.post(import_path, headers=local_headers, json={'lines': saved_line})
    assert imported.status_code == 200
    saved_id = imported.json()['records'][0]['id']
    saved_path = f'/api/relay/accounts/{saved_id}/result'
    rotation_path = f'/api/relay/accounts/{ROTATED_ID}/result'

    metadata = (await api.get('/api/relay/reauth-history', headers=local_headers)).json()['records']
    assert {item['id'] for item in metadata} == {saved_id, ROTATED_ID}
    assert all(set(item) <= {'id', 'email', 'finished_at', 'source'} for item in metadata)
    denied = await api.get(saved_path)
    foreign = await api.get(saved_path, headers={**local_headers, 'Origin': 'http://127.0.0.1:5034'})
    assert denied.status_code == 401 and foreign.status_code == 403
    expected = {'email': SAVED, 'password': PASSWORD, 'secret': SECRET, 'line': saved_line}
    detail = await api.get(saved_path, headers=local_headers)
    assert detail.status_code == 200 and detail.json() == expected
    assert 'no-store' in detail.headers['Cache-Control']
    rotated_line = '----'.join((ROTATED, ROTATED_PASSWORD, ROTATED_SECRET))
    rotated = (await api.get(rotation_path, headers=local_headers)).json()
    assert rotated == {'email': ROTATED, 'password': ROTATED_PASSWORD, 'secret': ROTATED_SECRET, 'line': rotated_line}

    failing = True
    delaying = False
    waiting_on_detail = asyncio.Event()
    release_detail = asyncio.Event()

    async def intercept_detail(route):
        if failing:
            return await route.fulfill(status=503, json={'detail': '模拟详情读取失败'})
        if delaying:
            waiting_on_detail.set()
            await release_detail.wait()
        await route.fallback()

    await context.route(ORIGIN + saved_path, intercept_detail)
    await context.add_init_script('''(() => {
        window.fixtureCopies = [];
        Object.defineProperty(navigator, "clipboard", {
            configurable: true,
            value: {writeText: async (text) => window.fixtureCopies.push(text)}
        });
    })();''')
    rows = page.locator('#relaySavedAccountRows tr')
    search = page.locator('#relaySavedAccountSearch')
    search_empty = page.locator('#relaySavedAccountSearchEmpty')
    dialog = page.locator('#relaySavedAccountDialog')
    fields = [dialog.locator('#relaySavedDetail' + name) for name in ('Email', 'Password', 'Secret')]
    copies = [dialog.locator('#relaySavedCopy' + name) for name in ('Email', 'Password', 'Secret', 'Line')]
    full_line = dialog.locator('#relaySavedDetailLine')

    def row(email):
        return rows.filter(has_text=email).get_by_role('button', name='查看资料')

    async def expect_fields(values):
        await expect(dialog).to_be_visible()
        await expect(copies[-1]).to_be_visible()
        assert [await field.input_value() for field in fields] == values

    async def expect_closed():
        await expect(dialog).to_be_hidden()
        assert all(not value for value in [await field.input_value() for field in [*fields, full_line]])

    try:
        await page.goto(ORIGIN + '/#relay')
        await expect(rows).to_have_count(2)
        list_text = '\n'.join(await rows.all_inner_texts())
        assert all(value not in list_text for value in (PASSWORD, SECRET, ROTATED_PASSWORD, ROTATED_SECRET))
        await row(SAVED).click()
        await expect(dialog.locator('#relaySavedDetailNotice')).to_contain_text('请重试')
        await expect(copies[-1]).to_be_hidden()
        failing = False
        await dialog.locator('#relaySavedDetailRetry').click()
        await expect_fields([SAVED, PASSWORD, SECRET])
        for button in copies:
            await button.click()
        assert await page.evaluate('window.fixtureCopies') == [SAVED, PASSWORD, SECRET, saved_line]
        await page.evaluate('''() => {
            navigator.clipboard.writeText = async () => { throw new Error("synthetic clipboard failure"); };
        }''')
        await copies[-1].click()
        await expect(full_line).to_be_visible()
        assert await full_line.input_value() == saved_line
        assert await full_line.evaluate('field => [field.selectionStart, field.selectionEnd]') == [0, len(saved_line)]
        await dialog.locator('#relaySavedDetailClose').click()
        await expect_closed()

        await page.reload()
        await expect(rows).to_have_count(2)
        await search.fill('missing@example.test')
        await expect(rows).to_have_count(0)
        await expect(search_empty).to_be_visible()
        await search.fill('  OLD-ROTATION  ')
        await expect(rows).to_have_count(1)
        await expect(search_empty).to_be_hidden()
        await row(ROTATED).click()
        await expect_fields([ROTATED, ROTATED_PASSWORD, ROTATED_SECRET])
        await dialog.locator('#relaySavedDetailClose').click()
        await expect_closed()
        await search.clear()
        await expect(rows).to_have_count(2)

        delaying = True
        await row(SAVED).click()
        await asyncio.wait_for(waiting_on_detail.wait(), timeout=5)
        await page.keyboard.press('Escape')
        await expect_closed()
        async with page.expect_event(
            'requestfinished', predicate=lambda request: request.url == ORIGIN + saved_path, timeout=5000
        ):
            release_detail.set()
        await page.evaluate('() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))')
        await expect_closed()

        updated_line = '----'.join((SAVED, UPDATED_PASSWORD, ROTATED_SECRET))
        response = await api.post(import_path, headers=local_headers, json={'lines': updated_line})
        assert response.status_code == 200 and response.json()['updated'] == 1
        updated = response.json()['records'][0]['id']
        stale = await api.get(saved_path, headers=local_headers)
        assert stale.status_code == 409 and set(stale.json()).isdisjoint(expected)
        assert updated != saved_id
        await page.locator('#relaySavedAccountRefresh').click()
        await expect(page.locator('#relaySavedAccountRefresh')).to_be_enabled()
        await row(SAVED).click()
        await expect_fields([SAVED, UPDATED_PASSWORD, ROTATED_SECRET])
        await dialog.locator('#relaySavedDetailClose').click()
        await expect_closed()
        stored = await page.evaluate('JSON.stringify({...localStorage,...sessionStorage})')
        assert all(value not in stored for value in (PASSWORD, SECRET, ROTATED_PASSWORD, ROTATED_SECRET, UPDATED_PASSWORD))
    finally:
        release_detail.set()
    print('PASS saved details: imported and rotated data, email search, local auth, stale ID, retry, copy, and modal cleanup')


async def check_start_save_retry(page, context, client):
    attempts = []
    expected_login = {'password': PASSWORD, 'secret': SECRET}
    failure = '本机未能保存账号资料，没有开始自动接入。请稍后重试。'

    async def fail_first_start(route):
        attempts.append(route.request.post_data_json.get('login'))
        if len(attempts) == 1:
            return await route.fulfill(status=503, json={'detail': failure, 'outcome': 'save_failed'})
        await route.fallback()

    await context.route(ORIGIN + '/api/relay/start', fail_first_start)
    await page.goto(ORIGIN + '/#relay')
    await connect_relay(page)
    emails = page.locator('#relayEmails')
    await emails.fill(account_lines([FAILED]))
    await page.locator('#relayImportStart').click()
    row = page.locator('#relayRows tr').filter(has_text=FAILED)
    await expect(row.locator('.badge')).to_have_text('失败')
    await expect(row).to_contain_text(failure)
    await expect(emails).to_have_value('')
    retry = row.get_by_role('button', name='开始授权并入站')
    await expect(retry).to_be_enabled()
    assert attempts == [expected_login] and client.authorized == 0
    await retry.click()
    await expect(row.locator('.badge')).to_have_text('成功')
    assert attempts == [expected_login, expected_login] and client.authorized == 1
    print('PASS start save_failed: the row reports failure and manual retry resends the original login')


async def main(*, details_only=False, start_retry_only=False):
    with tempfile.TemporaryDirectory(prefix='relay-queue-save-web-') as folder:
        root = Path(folder)
        history_path = root / 'history.dpapi'
        if details_only:
            old = rotation_record(ROTATED_ID, 1, email=ROTATED, secret=ROTATED_SECRET)
            HistoryStore(history_path).mutate(lambda data: data['records'].append(old))
        relay_client = Client() if start_retry_only else RelayClient()
        desk = RelayDesk(client_factory=lambda *_: relay_client, receiver_factory=Receiver,
                         login_runner=simulated_login, site_store=RelaySiteStore(root / 'sites.dpapi'))
        app = create_app(relay_desk=desk, history_path=history_path, checkpoint_dir=root / 'private',
                         result_path=root / 'result.txt')
        transport = httpx.ASGITransport(app=app)
        async with app.router.lifespan_context(app), httpx.AsyncClient(transport=transport, base_url=ORIGIN) as api, async_playwright() as driver:
            browser = await driver.chromium.launch(channel='chrome', headless=True)
            context = await browser.new_context(service_workers='block')
            page = await context.new_page()
            errors, saves, starts = [], [], []
            first_save_seen = asyncio.Event()
            first_save_release = asyncio.Event()
            fail_save = False
            fail_list = False
            page.on('pageerror', lambda _: errors.append('page script error'))

            def disk_history():
                return HistoryStore(history_path).read()

            async def intercept(route):
                request = route.request
                url = urlsplit(request.url)
                if f'{url.scheme}://{url.netloc}' != ORIGIN:
                    errors.append('unexpected external request')
                    return await route.abort()
                is_save = request.method == 'POST' and url.path == '/api/relay/import-accounts'
                is_start = request.method == 'POST' and url.path == '/api/relay/start'
                if is_save:
                    if set(request.post_data_json) != {'lines'}:
                        errors.append('queue import did not use plain credential storage')
                    saves.append(None)
                    save_number = len(saves) - 1
                    if save_number == 0:
                        first_save_seen.set()
                        await first_save_release.wait()
                if is_start and not start_retry_only:
                    data = request.post_data_json
                    starts.append((data['email'], data.get('task_concurrency')))
                    try:
                        stored = disk_history()['relay_imported_accounts']
                        if any(stored[email]['_line'] != account_lines([email]) for email in AUTOMATIC):
                            errors.append('saved login data did not match automatic import')
                    except KeyError:
                        errors.append('automatic login started before the whole batch was saved')
                if url.path == '/api/relay/reauth-history' and fail_list:
                    return await route.fulfill(status=503, json={'detail': '模拟列表读取失败'})

                async def send():
                    return await api.request(request.method, request.url, headers=await request.all_headers(),
                                             content=request.post_data_buffer)

                if is_save and fail_save:
                    with patch('history_store.save_private_state', side_effect=OSError('synthetic write failure')):
                        response = await send()
                else:
                    response = await send()
                if is_save:
                    saves[save_number] = (response.status_code, response.json())
                headers = {key: value for key, value in response.headers.items()
                           if key not in ('content-length', 'content-encoding', 'transfer-encoding')}
                await route.fulfill(status=response.status_code, headers=headers, body=response.content)

            await context.route('**/*', intercept)
            if details_only or start_retry_only:
                try:
                    if start_retry_only:
                        first_save_release.set()
                        await check_start_save_retry(page, context, relay_client)
                    else:
                        await check_saved_details(page, context, api)
                    assert not errors, errors
                finally:
                    await browser.close()
                return
            emails = page.locator('#relayEmails')
            add_only = page.locator('#relayImportOnly')
            add_and_start = page.locator('#relayImportStart')
            saved_rows = page.locator('#relaySavedAccountRows tr')
            queue_rows = page.locator('#relayRows tr')

            try:
                await page.goto(ORIGIN + '/#relay')
                await emails.fill(account_lines([SAVED]))
                await add_only.click()
                await asyncio.wait_for(first_save_seen.wait(), timeout=5)
                await expect(add_only).to_be_disabled()
                await expect(queue_rows).to_have_count(0)
                await page.locator('#relayImportForm').evaluate('form => form.dispatchEvent(new SubmitEvent("submit", {'
                                                                'cancelable: true, submitter: form.querySelector("#relayImportOnly")}))')
                first_save_release.set()
                await expect(queue_rows).to_have_count(1)
                await expect(saved_rows).to_contain_text([SAVED])
                await expect(emails).to_have_value('')
                assert len(saves) == 1 and saves[0][0] == 200 and saves[0][1]['imported'] == 1
                assert not starts
                disk = disk_history()
                assert disk['records'] == []
                assert disk['relay_imported_accounts'][SAVED]['_line'] == account_lines([SAVED])
                encrypted = history_path.read_bytes()
                assert encrypted.startswith(b'GPT2FA-DPAPI-1\n')
                assert all(value.encode() not in encrypted for value in (PASSWORD, SECRET))

                fail_list = True
                await page.reload()
                await expect(page.locator('#relaySavedAccountNotice')).to_contain_text('模拟列表读取失败')
                fail_list = False
                await page.locator('#relaySavedAccountRefresh').click()
                await expect(saved_rows).to_contain_text([SAVED])

                updated_line = f'{SAVED}----{UPDATED_PASSWORD}----{SECRET}'
                await emails.fill(updated_line)
                await add_only.click()
                await expect(emails).to_have_value('')
                await expect(saved_rows).to_have_count(1)
                assert len(saves) == 2 and saves[-1][1]['updated'] == 1
                assert disk_history()['relay_imported_accounts'][SAVED]['_line'] == updated_line
                assert not starts

                await emails.fill(PLAIN)
                await add_only.click()
                await expect(queue_rows.filter(has_text=PLAIN)).to_have_count(1)
                assert len(saves) == 2 and PLAIN not in disk_history()['relay_imported_accounts']

                await connect_relay(page)
                await expect(queue_rows.filter(has_text=PLAIN).get_by_role('button', name='开始授权并入站')).to_be_enabled()
                fail_save = True
                failed_line = account_lines([FAILED])
                await emails.fill(failed_line)
                await add_and_start.click()
                await expect(page.locator('#relayQueueMessage')).to_contain_text('保存')
                await expect(add_and_start).to_be_enabled()
                assert await emails.input_value() == failed_line
                await expect(queue_rows.filter(has_text=FAILED)).to_have_count(0)
                assert len(saves) == 3 and saves[-1][0] == 500
                assert FAILED not in disk_history()['relay_imported_accounts'] and not starts
                fail_save = False

                await page.locator('#relayTaskConcurrency').fill('3')
                await emails.fill(account_lines(AUTOMATIC))
                await add_and_start.click()
                await expect(page.locator('#relayRows .badge.success')).to_have_count(3, timeout=15000)
                await expect(saved_rows).to_have_count(4)
                assert len(saves) == 4 and saves[-1][1]['imported'] == 3
                assert sorted(starts) == sorted((email, 3) for email in AUTOMATIC)
                assert len(relay_client.created) == 3
                browser_storage = await page.evaluate('JSON.stringify({...localStorage,...sessionStorage})')
                saved_text = await page.locator('#relaySavedAccounts').inner_text()
                assert all(value not in browser_storage + saved_text for value in (PASSWORD, SECRET, UPDATED_PASSWORD))
                assert not errors, errors
            finally:
                first_save_release.set()
                await browser.close()
    print('PASS queue UI/API: encrypted save and reopen, update, failed save, email-only path, and 3 starts after persistence')


if __name__ == '__main__':
    asyncio.run(main(details_only='--details' in sys.argv[1:], start_retry_only='--start-retry' in sys.argv[1:]))
