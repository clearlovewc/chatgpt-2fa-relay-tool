"""Exercise multi-selection against synthetic histories; intercept every network request."""
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = 'http://127.0.0.1:5033'
SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'


def check():
    registration = [
        {'id': 'setup-a', 'created_at': 1795900000, 'status': 'completed', 'items': [
            {'id': 'r1', 'email': 'one@example.test', 'status': 'success', 'has_result': True},
            {'id': 'r2', 'email': 'two@example.test', 'status': 'success', 'has_result': True},
            {'id': 'r0', 'email': 'unfinished@example.test', 'status': 'failed', 'has_result': False},
        ]},
        {'id': 'setup-b', 'created_at': 1795901000, 'status': 'completed', 'items': [
            {'id': 'r3', 'email': 'three@example.test', 'status': 'success', 'has_result': True},
            {'id': 'r4', 'email': 'four@example.test', 'status': 'success', 'has_result': True},
        ]},
    ]
    credentials = {}
    for batch in registration:
        for index, item in enumerate(batch['items'], 1):
            item.update(line_number=index, has_credentials=True, message='模拟保存记录')
            credentials[item['id']] = {'email': item['email'], 'password': 'Dummy#Pass-' + item['id'],
                'secret': SECRET, 'verified': item['has_result'], 'stage': 'verified' if item['has_result'] else 'mailbox'}
    history = []
    for index in range(33):
        record = {'id': f'h{index}', 'email': f'member{index}@example.test', 'created_at': 1795900000-index,
            'finished_at': 1795901000-index, 'status': 'success', 'stage': 'verified', 'has_result': True,
            'has_history': index == 30, 'message': '模拟更换记录', 'events': []}
        history.append(record)
    history[30]['email'] = history[0]['email']
    history[1].update(status='interrupted', stage='sessions_pending', cleanup_pending=True)
    history[2].update(status='error', stage='initialized', has_result=False)
    rotation_batch = {'id': 'rotation-a', 'status': 'completed', 'items': history[:4],
        'counts': {'total': 4, 'success': 2, 'error': 1, 'interrupted': 1}}
    failures = set()
    requests = []
    unexpected = []
    errors = []
    checks = []

    def registration_line(task_id):
        data = credentials[task_id]
        return f"{data['email']}----{data['password']}----{data['secret']}"

    def rotation_line(record_id):
        record = next(row for row in history if row['id'] == record_id)
        return f"{record['email']}----Dummy#Pass-{record_id}----{SECRET}"

    with tempfile.TemporaryDirectory() as temporary, sync_playwright() as engine:
        browser = engine.chromium.launch(channel='chrome', headless=True)
        page = browser.new_page(viewport={'width': 1280, 'height': 900}, accept_downloads=True)
        page.set_default_timeout(10000)
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.add_init_script("""Object.defineProperty(navigator, 'clipboard', {
            configurable: true, value: {writeText: async value => { window.testCopied = value; }}
        });""")

        def intercept(route):
            request = route.request
            url = urlsplit(request.url)
            requests.append((request.method, url.path))
            if f'{url.scheme}://{url.netloc}' != ORIGIN or request.method != 'GET':
                unexpected.append((request.method, url.path))
                route.abort()
                return
            if url.path == '/' or url.path.startswith('/assets/'):
                path = ROOT/'web'/('index.html' if url.path == '/' else url.path.removeprefix('/assets/'))
                content_type = {'.html': 'text/html', '.css': 'text/css', '.js': 'application/javascript'}[path.suffix]
                route.fulfill(status=200, body=path.read_bytes(), content_type=content_type + '; charset=utf-8')
                return
            data = {}
            status = 200
            if url.path in ('/api/bootstrap', '/api/health'):
                data = {'app': 'chatgpt-2fa-local-web', 'api_version': 2, 'token': 'synthetic-local-token',
                    'registration_version': 7, 'session_cleanup_version': 3, 'relay_oauth': False,
                    'has_last_result': True, 'settings': {}, 'batch': rotation_batch}
            elif url.path == '/api/batch':
                data = {'batch': rotation_batch}
            elif url.path == '/api/registration':
                data = {'active': False, 'batches': registration}
            elif url.path == '/api/history':
                query = parse_qs(url.query)
                email = query.get('q', [''])[0]
                state = query.get('status', [''])[0]
                rows = [row for row in history if email.lower() in row['email'].lower() and (not state or row['status'] == state)]
                offset = int(query.get('offset', [0])[0])
                limit = int(query.get('limit', [30])[0])
                data = {'records': rows[offset:offset+limit], 'total': len(rows)}
            elif match := re.fullmatch(r'/api/registration/tasks/(r\d+)/credentials', url.path):
                task_id = match[1]
                if task_id in failures:
                    status, data = 409, {'detail': '模拟读取失败'}
                else:
                    data = credentials[task_id]
            elif match := re.fullmatch(r'/api/registration/batches/([^/]+)/results', url.path):
                batch = next(row for row in registration if row['id'] == match[1])
                lines = [registration_line(row['id']) for row in batch['items'] if row['has_result']]
                data = {'text': '\n'.join(lines), 'count': len(lines)}
            elif match := re.fullmatch(r'/api/history/(h\d+)/result', url.path):
                record_id = match[1]
                if record_id in failures:
                    status, data = 409, {'detail': '模拟读取失败'}
                else:
                    data = {'line': rotation_line(record_id), 'cleanup_pending': record_id == 'h1'}
            elif url.path == '/api/batches/rotation-a/results':
                data = {'line': '\n'.join(rotation_line(row['id']) for row in history[:4] if row['status'] == 'success'), 'count': 2}
            else:
                unexpected.append((request.method, url.path))
                status, data = 404, {'detail': 'Unexpected synthetic route'}
            route.fulfill(status=status, body=json.dumps(data), content_type='application/json')

        page.route('**/*', intercept)

        def checkbox(root, record_id):
            return page.locator(f'{root} input[data-result-select][value="{record_id}"]')

        def copy_and_download(textarea, copy_button, download_button, expected):
            expect(page.locator(textarea)).to_have_value(expected)
            expect(page.locator(textarea)).to_have_class(re.compile('secret-masked'))
            page.locator(copy_button).click()
            page.wait_for_function('(value) => window.testCopied === value', arg=expected)
            with page.expect_download() as received:
                page.locator(download_button).click()
            destination = Path(temporary)/'download.txt'
            received.value.save_as(destination)
            assert destination.read_bytes() == (expected.replace('\n', '\r\n') + '\r\n').encode('utf-8')

        try:
            page.goto(ORIGIN + '/#register')
            expect(page.locator('.register-task')).to_have_count(5)
            expect(checkbox('#registerBatches', 'r0')).to_be_disabled()
            expect(page.locator('#registerReadSelectedResults')).to_be_disabled()
            checkbox('#registerBatches', 'r1').check()
            checkbox('#registerBatches', 'r3').check()
            expect(page.locator('#registerSelectedResultsCount')).to_have_text('已选 2 条')
            assert page.locator('#registerSelectAllResults').evaluate('node => node.indeterminate')
            page.locator('#registerRefresh').click()
            expect(checkbox('#registerBatches', 'r1')).to_be_checked()
            expect(checkbox('#registerBatches', 'r3')).to_be_checked()
            page.locator('#registerReadSelectedResults').click()
            expected = '\n'.join(registration_line(key) for key in ('r1', 'r3'))
            copy_and_download('#registerResultText', '#registerCopy', '#registerDownload', expected)
            checks.append('setup_cross_batch_refresh_copy_download')

            page.locator('#registerClearResultSelection').click()
            page.locator('[data-result-select-group][value="setup-a"]').check()
            expect(page.locator('#registerSelectedResultsCount')).to_have_text('已选 2 条')
            page.locator('#registerSelectAllResults').check()
            expect(page.locator('#registerSelectedResultsCount')).to_have_text('已选 4 条')
            checkbox('#registerBatches', 'r4').uncheck()
            assert page.locator('#registerSelectAllResults').evaluate('node => node.indeterminate')
            page.locator('#registerClearResultSelection').click()
            checkbox('#registerBatches', 'r1').check()
            checkbox('#registerBatches', 'r3').check()
            failures.add('r3')
            page.locator('#registerReadSelectedResults').click()
            expect(page.locator('#registerResultText')).to_have_value(registration_line('r1'))
            expect(page.locator('#registerResultNotice')).to_contain_text('1 条读取失败')
            expect(page.locator('#registerResultNotice')).to_contain_text('three@example.test')
            expect(checkbox('#registerBatches', 'r3')).to_be_checked()
            failures.add('r1')
            page.locator('#registerReadSelectedResults').click()
            expect(page.locator('#registerFeedback')).to_contain_text('2 条读取失败')
            expect(page.locator('#registerResults')).to_be_hidden()
            expect(page.locator('#registerResultText')).to_have_value('')
            failures.clear()
            page.locator('#registerReadSelectedResults').click()
            expect(page.locator('#registerResultText')).to_have_value(expected)
            checks.append('setup_group_select_partial_failure_retry_no_stale_output')

            page.locator('[data-task-id="r0"]').get_by_role('button', name='查看已保存资料', exact=True).click()
            expect(page.locator('#registerResultTitle')).to_have_text('已保存资料（尚未完成）')
            page.get_by_role('button', name='读取成功结果', exact=True).first.click()
            expect(page.locator('#registerResultText')).to_have_value('\n'.join(registration_line(key) for key in ('r1', 'r2')))
            checks.append('setup_existing_single_and_batch_reads_preserved')
            preview = ROOT/'.planning/history-multiselect-20261129/selection-preview.png'
            page.locator('[aria-labelledby="registerHistoryTitle"]').screenshot(path=str(preview))

            page.locator('#historyNav').click()
            expect(page.locator('#historyRows tr')).to_have_count(30)
            expect(checkbox('#historyRows', 'h2')).to_be_disabled()
            checkbox('#historyRows', 'h0').check()
            page.locator('#historyNext').click()
            expect(page.locator('#historyRows tr')).to_have_count(3)
            checkbox('#historyRows', 'h30').check()
            page.locator('#historyPrev').click()
            expect(checkbox('#historyRows', 'h0')).to_be_checked()
            expect(page.locator('#historySelectedResultsCount')).to_have_text('已选 2 条')
            page.locator('#refreshHistoryButton').click()
            expect(checkbox('#historyRows', 'h0')).to_be_checked()
            page.locator('#historyReadSelectedResults').click()
            expected = '\n'.join(rotation_line(key) for key in ('h0', 'h30'))
            copy_and_download('#historyResultInput', '#copyHistoryResult', '#downloadHistoryResult', expected)
            page.locator('#closeDialogButton').click()
            checks.append('history_cross_page_same_email_distinct_records_copy_download')

            failures.add('h30')
            page.locator('#historyReadSelectedResults').click()
            expect(page.locator('#historyResultInput')).to_have_value(rotation_line('h0'))
            expect(page.locator('#recordDialogMeta')).to_contain_text('1 条读取失败')
            page.locator('#closeDialogButton').click()
            failures.add('h0')
            page.locator('#historyReadSelectedResults').click()
            expect(page.locator('#historyMessage')).to_contain_text('2 条读取失败')
            expect(page.locator('#recordDialog')).not_to_be_visible()
            expect(page.locator('#historyResultInput')).to_have_value('')
            failures.clear()
            page.locator('#historyClearResultSelection').click()
            checkbox('#historyRows', 'h0').check()
            checkbox('#historyRows', 'h1').check()
            page.locator('#historyReadSelectedResults').click()
            expect(page.locator('#recordDialogTitle')).to_contain_text('会话待清理')
            expect(page.locator('.dialog-note')).to_contain_text('1 条新密钥已验证，但会话清理尚未完成')
            page.locator('#closeDialogButton').click()
            page.locator('#historyStatus').select_option('success')
            expect(page.locator('#historySelectedResultsCount')).to_have_text('已选 0 条')
            page.locator('#historySelectAllResults').check()
            expect(page.locator('#historySelectedResultsCount')).to_have_text('已选 30 条')
            page.locator('#historyClearResultSelection').click()
            checks.append('history_partial_failure_cleanup_pending_filter_and_page_selection')

            page.locator('#workspaceNav').click()
            expect(page.locator('#batchRows tr')).to_have_count(4)
            expect(checkbox('#batchRows', 'h2')).to_be_disabled()
            checkbox('#batchRows', 'h0').check()
            checkbox('#batchRows', 'h3').check()
            page.locator('#batchReadSelectedResults').click()
            expected = '\n'.join(rotation_line(key) for key in ('h0', 'h3'))
            copy_and_download('#resultInput', '#copyButton', '#downloadButton', expected)
            checkbox('#batchRows', 'h1').check()
            page.locator('#batchReadSelectedResults').click()
            expect(page.locator('#resultBadge')).to_have_text('会话待清理')
            expect(page.locator('#resultContext')).to_contain_text('1 条新密钥已验证，但会话清理尚未完成')
            failures.update(('h0', 'h1', 'h3'))
            page.locator('#batchReadSelectedResults').click()
            expect(page.locator('#resultEmpty')).to_contain_text('3 条读取失败')
            expect(page.locator('#resultInput')).to_have_value('')
            expect(page.locator('#copyButton')).to_be_disabled()
            failures.clear()
            page.locator('#batchClearResultSelection').click()
            expect(page.locator('#batchReadSelectedResults')).to_be_disabled()
            page.locator('#batchResultsButton').click()
            expect(page.locator('#resultInput')).to_have_value(expected)
            checks.append('current_batch_multiselect_copy_download_cleanup_and_failed_read')

            page.set_viewport_size({'width': 390, 'height': 844})
            for nav, selector in (('#registerNav', '#registerReadSelectedResults'),
                                  ('#historyNav', '#historyReadSelectedResults'),
                                  ('#workspaceNav', '#batchReadSelectedResults')):
                page.locator(nav).click()
                expect(page.locator(selector)).to_be_visible()
                assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth + 1'), nav
            checks.append('all_three_views_mobile_layout')
            assert not unexpected, f'Unexpected request paths: {unexpected}'
            assert not errors, f'Browser errors: {errors}'
            checks.append('only_get_requests_no_external_traffic_no_page_errors')
            report = {'checks': checks, 'passed': len(checks), 'external_requests': 0,
                'mutation_requests': 0, 'page_errors': errors}
            destination = ROOT/'.planning/history-multiselect-20261129/browser-check.json'
            destination.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
            print(json.dumps(report, ensure_ascii=False))
        finally:
            browser.close()


if __name__ == '__main__':
    check()
