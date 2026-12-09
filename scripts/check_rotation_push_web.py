"""Check 2FA and relay push together in Chrome with an isolated local app."""

import argparse
import asyncio
from datetime import datetime, timezone
from pathlib import Path
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
from playwright.async_api import async_playwright, expect

from check_relay_login import CATALOG, Client, PASSWORD, Receiver
from check_rotation_push import NEW_SECRET, SITE, account_line
from check_task_concurrency_web import connect_relay
from local_tool import parse_line
from relay_desk import RelayDesk
from relay_login import LoginError
from relay_options import normalize_settings
from relay_sites import RelaySiteStore
from web_tool import BASE_URL, create_app


DISABLED = 'disabled-push@example.test'
SUCCESS = 'browser-push-success@example.test'
FAILED = 'browser-push-failed@example.test'
EXPIRY = '2099-12-31T12:30'
RELAY_CATALOG = {**CATALOG, 'proxies': [{'id': 7, 'name': 'Mock proxy'}]}
EXPECTED_SETTINGS = {
    'notes': 'Current browser settings', 'group_ids': [1], 'proxy_id': 7,
    'upstream_request_id_header': 'x-fixture-request', 'concurrency': 19, 'load_factor': 4,
    'priority': 3, 'rate_multiplier': 0.75,
    'expires_at': int(datetime.fromisoformat(EXPIRY).replace(tzinfo=timezone.utc).timestamp()),
    'auto_pause_on_expired': False, 'workspace_policy': 'any', 'expected_workspace_id': 'team-one',
    'codex_fingerprint_mode': 'session', 'plan_type_override': 'team',
    'model_mode': 'whitelist', 'allowed_models': ['fixture-model'], 'model_mapping': {},
    'passthrough': True, 'passthrough_model_filter': True, 'flatten_namespaces': True,
    'ws_mode': 'http_bridge', 'long_context_billing': True, 'codex_cli_only': True,
    'codex_cli_only_allow_app_server': True, 'compact_mode': 'force_on',
    'compact_model_mapping': {'fixture-model': 'fixture-compact'}, 'image_size_tiers': ['1K', '4K'],
    'temp_unschedulable_rules': [{'error_code': 429, 'duration_minutes': 10, 'keywords': ['fixture'],
                                  'description': 'Fixture rule', 'scope': 'account'}],
}


class RelayClient(Client):
    def catalog(self):
        return RELAY_CATALOG


async def fill_relay_settings(page):
    await page.locator('#relayGroupsPicker summary').click()
    await page.locator('#relayGroupOptions input').check()
    await page.locator('#relayGroupsPicker summary').click()
    for field, value in {
        'Concurrency': '19', 'LoadFactor': '4', 'Priority': '3', 'RateMultiplier': '0.75',
        'ExpiresAt': EXPIRY, 'UpstreamId': 'x-fixture-request', 'WorkspaceId': 'team-one',
    }.items():
        await page.locator('#relay' + field).fill(value)
    for field, value in {'Proxy': '7', 'CodexFingerprintMode': 'session', 'PlanTypeOverride': 'team'}.items():
        await page.locator('#relay' + field).select_option(value)
    await page.locator('#relayAutoPause').uncheck()
    await page.locator('#relayBusinessOnly').uncheck()

    await page.locator('#relayModelSettings summary').click()
    await page.locator('#relayModelMode').select_option('whitelist')
    await page.locator('#relayWhitelistInput').fill('fixture-model')
    await page.locator('#relayWhitelistAdd').click()

    await page.locator('#relayRequestSettings summary').click()
    for field in ('Passthrough', 'PassthroughModelFilter', 'ToolCompatibility',
                  'CodexOnly', 'CodexAllowAppServer', 'LongContext'):
        await page.locator('#relay' + field).check()
    await page.locator('#relayWebSocketMode').select_option('http_bridge')

    await page.locator('#relayCompactSettings summary').click()
    await page.locator('#relayCompactMode').select_option('force_on')
    await page.locator('#relayImageSizes input[value="2K"]').uncheck()
    await page.locator('#relayCompactMappingAdd').click()
    await page.locator('#relayCompactMappings input').nth(0).fill('fixture-model')
    await page.locator('#relayCompactMappings input').nth(1).fill('fixture-compact')

    await page.locator('#relayOperationSettings summary').click()
    await page.locator('#relayNotes').fill('Current browser settings')
    await page.locator('#relayTempRuleAdd').click()
    for field, value in zip(await page.locator('#relayTempRules input').all(), ('429', '10', 'fixture', 'Fixture rule')):
        await field.fill(value)
    await page.locator('#relayTempRules select').select_option('account')


async def main(screenshot=None):
    client = RelayClient()
    sites, connections, submissions, errors = [], [], [], []
    legacy = False

    def get_client(site, _):
        sites.append(site)
        return client

    async def rotate(line, **_):
        email, _, _ = parse_line(line)
        return {'ok': True, 'stage': 'verified', 'line': account_line(email, NEW_SECRET)}

    async def sign_in(url, email, password, secret, *, on_callback, **_):
        assert password == PASSWORD and secret == NEW_SECRET, 'Login did not use the verified new key'
        if email == FAILED:
            raise LoginError('模拟推送登录失败')
        state = parse_qs(urlsplit(url).query)['state'][0]
        callback = 'http://localhost:1455/auth/callback?' + urlencode({'state': state, 'code': email})
        return on_callback(callback)

    with tempfile.TemporaryDirectory(prefix='rotation-push-web-') as folder:
        root = Path(folder)
        desk = RelayDesk(client_factory=get_client, receiver_factory=Receiver,
                         login_runner=sign_in, site_store=RelaySiteStore(root / 'sites.dpapi'))
        app = create_app(runner=rotate, history_path=root / 'history.dpapi', checkpoint_dir=root / 'private',
                         result_path=root / 'result.txt', relay_desk=desk)
        transport = httpx.ASGITransport(app=app)
        async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=transport, base_url=BASE_URL,
        ) as api, async_playwright() as driver:
            browser = await driver.chromium.launch(channel='chrome', headless=True)
            context = await browser.new_context(viewport={'width': 1280, 'height': 1000},
                                                service_workers='block', timezone_id='UTC')

            async def intercept(route):
                request = route.request
                url = urlsplit(request.url)
                if f'{url.scheme}://{url.netloc}' != BASE_URL:
                    errors.append('unexpected external request')
                    return await route.abort()
                response = await api.request(request.method, request.url, headers=await request.all_headers(),
                                             content=request.post_data_buffer)
                if url.path == '/api/bootstrap' and legacy:
                    data = response.json()
                    data.pop('auto_push_relay_version')
                    return await route.fulfill(status=response.status_code, json=data)
                if request.method == 'POST' and url.path == '/api/relay/connect' and response.is_success:
                    connections.append(response.json()['connection_id'])
                if request.method == 'POST' and url.path == '/api/batches':
                    payload = request.post_data_json
                    submissions.append((response.status_code, payload.get('auto_push_relay'), payload.get('relay_push')))
                headers = {key: value for key, value in response.headers.items()
                           if key not in ('content-length', 'content-encoding', 'transfer-encoding')}
                await route.fulfill(status=response.status_code, headers=headers, body=response.content)

            await context.route('**/*', intercept)
            page = await context.new_page()
            page.on('pageerror', lambda _: errors.append('unexpected page error'))
            option = page.locator('#autoPushRelay')
            accounts = page.locator('#accountInput')
            start = page.locator('#startButton')
            try:
                await page.goto(BASE_URL + '/')
                await expect(option).to_be_enabled()
                await expect(option).not_to_be_checked()
                await accounts.fill(account_line(DISABLED))
                await option.check()
                await start.click()
                await expect(page.locator('#formError')).to_contain_text('连接目标站点')
                assert await accounts.input_value() == account_line(DISABLED)
                assert not submissions, 'Unconnected push submitted a batch'

                await option.uncheck()
                await start.click()
                await expect(page.locator('#batchBadge')).to_have_text('本批次结束')
                await expect(page.locator('#countSuccess')).to_have_text('1')
                assert submissions == [(202, None, None)] and client.authorized == 0

                await page.locator('#relayNav').click()
                await connect_relay(page)
                await fill_relay_settings(page)
                await page.locator('#workspaceNav').click()
                await option.check()
                await accounts.fill('\n'.join(account_line(email) for email in (SUCCESS, FAILED)))
                await start.click()
                await expect(page.locator('#batchBadge')).to_have_text('本批次结束', timeout=10000)
                await expect(page.locator('#countSuccess')).to_have_text('2')
                assert sites == [SITE] and len(connections) == 1 and len(submissions) == 2
                http_status, enabled, push = submissions[-1]
                assert http_status == 202 and enabled is True
                assert push['connection_id'] == connections[0], 'Batch used the wrong relay connection'
                assert push['settings'] == EXPECTED_SETTINGS, 'Batch did not submit the complete current relay settings'
                assert [email for email, _, _ in client.created] == [SUCCESS]
                assert client.created[0][1] == normalize_settings(EXPECTED_SETTINGS, RELAY_CATALOG)

                for email, push_label in ((SUCCESS, '已推送号池'), (FAILED, '推送失败')):
                    row = page.locator('#batchRows tr').filter(has_text=email)
                    await expect(row.locator('.badge')).to_have_text(['成功', push_label])
                    await expect(row.get_by_role('button', name='查看结果')).to_be_visible()
                if screenshot:
                    await page.locator('#workspaceView').screenshot(path=screenshot, animations='disabled')
                await page.locator('#batchResultsButton').click()
                await expect(page.locator('#resultSummary')).to_have_text('已读取本批 2 条成功结果')
                assert (await page.locator('#resultInput').input_value()).splitlines() == [
                    account_line(SUCCESS, NEW_SECRET), account_line(FAILED, NEW_SECRET),
                ]

                legacy = True
                await page.reload()
                await expect(start).to_be_enabled()
                await expect(page.locator('#autoPushRelayOption')).to_be_hidden()
                await expect(option).to_be_disabled()
                assert not errors, errors
            finally:
                await browser.close()
    print('PASS 2FA push UI/API: default off, blocked without a relay, complete current settings, separate outcomes, legacy option hidden')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--screenshot', type=Path, help='Save the synthetic batch view as a PNG')
    asyncio.run(main(parser.parse_args().screenshot))
