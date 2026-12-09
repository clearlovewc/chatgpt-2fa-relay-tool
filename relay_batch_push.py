"""Send a verified 2FA result through the existing relay authorization flow."""
from __future__ import annotations

import asyncio
from contextlib import contextmanager, suppress

from local_tool import parse_line
from relay_desk import DeskError


_RESULT_MESSAGES = {
    'success': '账号已推送号池，入站设置已核对。',
    'already_exists': '号池已有对应账号，已跳过重复添加。',
    'failed': '自动推送未完成，新 2FA 已保存。可点击「查看结果」，再到「中转站上号」重新接入。',
    'unknown': '推送结果尚未确认，请先在号池按邮箱或账号 ID 核对。',
    'interrupted': '推送已暂停，新 2FA 已保存。',
}


class RelayBatchPush:
    def __init__(self, desk):
        self.desk = desk

    def prepare(self, connection_id, settings):
        return self.desk.prepare_batch_push(connection_id, settings)

    @contextmanager
    def hold(self, config, owner):
        self.desk.reserve_batch_push(config['connection_id'], config['site_key'], owner)
        try:
            yield
        finally:
            self.desk.release_batch_push(owner)

    async def run(self, line, config, *, task_concurrency, progress, stopped):
        connection_id = config['connection_id']
        flow_id = None
        account_id = None
        write_started = False

        def result(status, message=None):
            return {'status': status, 'message': message or _RESULT_MESSAGES[status],
                    'account_id': account_id, 'write_started': write_started}

        @contextmanager
        def admit():
            if stopped():
                raise DeskError(409, '推送已暂停。', 'interrupted')
            yield

        def before_create():
            nonlocal write_started
            # Recording the intent is a prerequisite for creating the remote account.
            progress({'write_started': True})
            write_started = True

        try:
            email, password, secret = parse_line(line)
            started = await asyncio.to_thread(
                self.desk.start, connection_id, email, settings=config['settings'],
                login={'password': password, 'secret': secret}, task_concurrency=task_concurrency,
                _batch_push_admission=admit, _before_create=before_create,
            )
            flow_id = started['flow_id']
            del started, line, password, secret
            cancelled = False
            previous_message = None
            while True:
                if stopped() and not cancelled:
                    try:
                        cancelled = self.desk.cancel(connection_id, flow_id)['status'] == 'failed'
                    except DeskError as exc:
                        if exc.outcome != 'busy':
                            raise
                view = self.desk.status(connection_id, flow_id)
                account_id = view.get('account_id')
                if view.get('write_started') is True:
                    write_started = True
                status = view['status']
                if status not in ('starting', 'pending', 'busy'):
                    if status == 'failed' and cancelled:
                        return result('interrupted')
                    return result(status if status in _RESULT_MESSAGES else 'failed')
                message = '正在登录并推送号池。'
                if status == 'busy':
                    message = '正在核对号池推送结果。'
                elif view.get('login_stage') == 'waiting_user':
                    message = '请在本次推送打开的 Chrome 窗口完成验证。'
                if message != previous_message:
                    progress({'status': 'running', 'message': message})
                    previous_message = message
                await asyncio.sleep(0.25)
        except DeskError as exc:
            account_id = exc.account_id or account_id
            if exc.outcome in ('already_exists', 'unknown', 'interrupted'):
                return result(exc.outcome)
            if exc.outcome == 'connection_expired' and not write_started:
                return result('failed', '中转站连接已过期，新 2FA 已保存。')
            return result('unknown' if write_started else 'failed')
        except Exception:
            return result('unknown' if write_started else 'failed')
        finally:
            if flow_id is not None:
                with suppress(DeskError):
                    self.desk.cancel(connection_id, flow_id)
                await asyncio.to_thread(self.desk.wait_for_login_exit, flow_id)
