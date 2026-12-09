"""Persistent, explicitly selected reauthorization batches over the existing OAuth flow."""
from __future__ import annotations

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager
from copy import deepcopy
import re
import secrets
import threading
import time

from fastapi import HTTPException

from private_state import PrivateStateError
from relay_admin import RelayError
from relay_desk import DeskError, validate_task_concurrency


_KEY = 'relay_reauth_batches'
_TERMINAL = {'success', 'error', 'skipped', 'interrupted', 'unknown'}
_STORAGE_ERROR = '重授权记录保存失败，已停止后续账号。请保留本机记录并核对正在处理的账号结果。'


class RelayReauthManager:
    def __init__(self, history, desk):
        self.history = history
        self.desk = desk
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._worker = None
        self._closing = False
        self._cancel_requested = False
        self._storage_failed = False

    @property
    def store(self):
        return self.history.store

    @staticmethod
    def _batch(data, batch_id):
        for batch in data.get(_KEY, []):
            if batch['id'] == batch_id:
                return batch
        raise DeskError(404, '没有找到这次重授权任务。')

    def initialize(self):
        """A process restart never silently resubmits an uncertain external write."""
        with self._lock:
            data = self.store.read()
            if not any(b['status'] == 'running' for b in data.get(_KEY, [])):
                return
            def recover(state):
                for batch in state.get(_KEY, []):
                    if batch['status'] != 'running':
                        continue
                    for item in batch['items']:
                        if item['status'] == 'running':
                            item.update(status='unknown', message='后台上次在处理此账号时中断。请先在中转站核对原账号状态。',
                                        finished_at=time.time())
                        elif item['status'] == 'queued':
                            item.update(status='interrupted', message='后台已重启，此账号尚未开始。重新连接后可重新选择。',
                                        finished_at=time.time())
                    batch.update(status='interrupted', finished_at=time.time(),
                                 message='已保留上次重授权记录。请重新连接站点并查询当前失效账号。')
            self.store.mutate(recover)

    def _public(self, batch):
        if batch is None:
            return None
        fields = ('id', 'status', 'created_at', 'finished_at', 'message', 'stop_requested', 'source')
        result = {key: deepcopy(batch.get(key)) for key in fields}
        result['task_concurrency'] = batch.get('task_concurrency', 1)
        item_fields = ('id', 'account_id', 'record_id', 'email', 'workspace', 'status', 'stage',
                       'message', 'started_at', 'finished_at')
        result['items'] = [{key: deepcopy(item.get(key)) for key in item_fields} for item in batch['items']]
        result['counts'] = {status: sum(item['status'] == status for item in result['items'])
                            for status in ('queued', 'running', *_TERMINAL)}
        result['counts']['total'] = len(result['items'])
        if self._storage_failed:
            result.update(status='interrupted', message=_STORAGE_ERROR)
        return result

    def snapshot(self):
        with self._lock:
            batches = self.store.read().get(_KEY, [])
            return self._public(batches[-1] if batches else None)

    def batch_snapshot(self, batch_id):
        with self._lock:
            return self._public(self._batch(self.store.read(), batch_id))

    def is_active(self):
        with self._lock:
            return self._worker is not None and self._worker.is_alive()

    def candidates(self, connection_id, page=1, email=None):
        if type(page) is not int or not 1 <= page <= 10000:
            raise DeskError(422, '请选择有效的账号列表页码。')
        if email is None:
            result = self.desk.unauthorized_accounts(connection_id, page)
        else:
            if not isinstance(email, str) or not email.strip():
                raise DeskError(422, '请输入有效的查询邮箱。')
            result = self.desk.unauthorized_accounts(connection_id, page, email=email)
        available = {item['email'].casefold(): item for item in self.history.relay_history()['records']}
        for item in result['items']:
            item['history'] = deepcopy(available.get(item.get('email', '').casefold()))
            if item['history'] is None:
                item['eligible'] = False
                missing = '本机没有可用的账号资料，请先导入该邮箱的当前密码和 2FA。'
                reason = item.get('reason')
                item['reason'] = f'{reason} {missing}' if reason else missing
        return result

    def submit(self, connection_id, items, request_id, *, task_concurrency=1, _source='manual'):
        validate_task_concurrency(task_concurrency)
        if _source not in ('manual', 'watch'):
            raise DeskError(422, '重授权任务来源无效。')
        if (not isinstance(request_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{8,128}', request_id)
                or not isinstance(items, list) or not 1 <= len(items) <= 500):
            raise DeskError(422, '请选择 1 至 500 个账号后重新提交。')
        seen = set()
        for item in items:
            if (not isinstance(item, dict) or set(item) != {'account_id', 'record_id'}
                    or type(item['account_id']) is not int or not 1 <= item['account_id'] <= (1 << 53) - 1
                    or not isinstance(item['record_id'], str) or not 1 <= len(item['record_id']) <= 128
                    or item['account_id'] in seen):
                raise DeskError(422, '账号选择无效或重复，请刷新失效账号列表。')
            seen.add(item['account_id'])
        with self._lock:
            if self._closing or self._storage_failed:
                raise DeskError(503, _STORAGE_ERROR if self._storage_failed else '后台正在关闭，请稍后再试。')
            site_key = self.desk.connection_key(connection_id)
            for existing in self.store.read().get(_KEY, []):
                if existing['request_id'] == request_id:
                    selection = [{'account_id': i['account_id'], 'record_id': i['record_id']} for i in existing['items']]
                    if existing['site_key'] != site_key or selection != items:
                        raise DeskError(409, '重复提交的账号选择已变化，请刷新后重新选择。')
                    return {'batch': self._public(existing)}
            if self.is_active():
                raise DeskError(409, '已有重授权任务正在运行，请等待完成后再提交。')
            if self.history.is_active():
                raise DeskError(409, '2FA 更换任务正在运行，请完成后再重授权。')
            known = {r['id']: r for r in self.history.relay_history()['records']}
            if any(i['record_id'] not in known for i in items):
                raise DeskError(409, '所选账号资料已变化或没有可用密钥，请刷新后选择最新资料。')
            batch_id = secrets.token_hex(16)
            self.desk.reserve_reauthorization(connection_id, batch_id)
            now = time.time()
            rows = [{'id': secrets.token_hex(12), **deepcopy(item),
                     'email': known[item['record_id']]['email'], 'workspace': None,
                     'status': 'queued', 'stage': '', 'message': '等待检查原账号并重授权。',
                     'started_at': None, 'finished_at': None} for item in items]
            batch = {'id': batch_id, 'request_id': request_id, 'site_key': site_key,
                     'source': _source, 'task_concurrency': task_concurrency,
                     'status': 'running', 'created_at': now, 'finished_at': None,
                     'message': '已保存选择，正在恢复原账号。', 'items': rows, 'stop_requested': False}
            saved = False
            try:
                self.store.mutate(lambda state: state.setdefault(_KEY, []).append(batch))
                saved = True
                self._cancel_requested = False
                worker = threading.Thread(target=self._run, args=(connection_id, batch_id, task_concurrency),
                                          name='relay-reauthorization-batch', daemon=False)
                self._worker = worker
                worker.start()
            except Exception:
                self._worker = None
                self.desk.release_reauthorization(batch_id)
                if saved:
                    try:
                        def interrupt(state):
                            item_batch = self._batch(state, batch_id)
                            item_batch.update(status='interrupted', finished_at=time.time(),
                                              message='后台任务未能启动，此批账号均未操作。')
                            for item in item_batch['items']:
                                item.update(status='interrupted', message='尚未开始账号操作。', finished_at=time.time())
                        self.store.mutate(interrupt)
                    except Exception:
                        self._storage_failed = True
                raise DeskError(503, '未能保存或启动重授权任务，没有开始账号操作。') from None
            return {'batch': self._public(batch)}

    def _fail_storage(self):
        with self._condition:
            self._storage_failed = True
            self._condition.notify_all()

    def _save(self, change):
        with self._lock:
            try:
                self.store.mutate(change)
            except PrivateStateError:
                self._fail_storage()
                raise

    def _update(self, batch_id, item_id=None, **changes):
        def update(state):
            target = self._batch(state, batch_id)
            if item_id is not None:
                target = next(i for i in target['items'] if i['id'] == item_id)
            target.update(changes)
        self._save(update)

    @staticmethod
    def _safe_error(exc):
        if isinstance(exc, RelayError):
            return exc.message
        if isinstance(exc, HTTPException) and isinstance(exc.detail, str):
            return exc.detail
        return '重授权未完成，请查看最后阶段并核对原账号。'

    def _check_start_allowed(self):
        if self._storage_failed:
            raise PrivateStateError(_STORAGE_ERROR)
        if self._closing or self._cancel_requested:
            raise DeskError(409, '本次账号重授权已取消，未开始登录。')

    @contextmanager
    def _admit_login(self):
        with self._lock:
            self._check_start_allowed()
            yield

    def _run_item(self, connection_id, batch_id, item, task_concurrency):
        item_id = item['id']
        fid = None
        login = None
        try:
            with self._lock:
                self._check_start_allowed()
            email, login = self.history.relay_login(item['record_id'])
            if email.casefold() != item['email'].casefold():
                raise DeskError(409, '历史账号发生变化，请重新选择。')

            def save_target(target):
                self._update(batch_id, item_id, workspace=target['workspace'])

            started = self.desk.start_reauthorization(
                connection_id, item['account_id'], email, login, owner=batch_id, on_target=save_target,
                task_concurrency=task_concurrency, _admission=self._admit_login)
            login = None
            fid = started['flow_id']
            last = None
            while True:
                with self._lock:
                    cancel = self._closing or self._cancel_requested or self._storage_failed
                if cancel:
                    try:
                        self.desk.cancel(connection_id, fid)
                    except DeskError as exc:
                        if exc.outcome != 'busy':
                            raise
                view = self.desk.status(connection_id, fid)
                status = view['status']
                if status not in ('starting', 'pending', 'busy'):
                    mapped = 'success' if status == 'success' else 'unknown' if status == 'unknown' else 'error'
                    self._update(batch_id, item_id, status=mapped,
                                 stage='complete' if mapped == 'success' else view.get('login_stage', ''),
                                 message=view.get('message') or '本次账号未恢复，请检查登录阶段。', finished_at=time.time())
                    break
                progress = (view.get('login_stage') or status,
                            view.get('login_message') or '正在等待授权完成。')
                if progress != last and not self._storage_failed:
                    try:
                        self._update(batch_id, item_id, stage=progress[0], message=progress[1])
                    except PrivateStateError:
                        # Let an authorization already being applied report its outcome.
                        pass
                    last = progress
                with self._condition:
                    self._condition.wait(0.25)
        except PrivateStateError:
            self._fail_storage()
        except Exception as exc:
            with self._lock:
                outcome = exc.outcome if isinstance(exc, DeskError) else None
                try:
                    self._update(batch_id, item_id, status='unknown' if outcome == 'unknown' else 'error',
                                 message=self._safe_error(exc), finished_at=time.time())
                    if outcome == 'connection_expired':
                        self._update(batch_id, stop_requested=True)
                except PrivateStateError:
                    pass
        finally:
            login = None
            if fid is not None:
                try:
                    self.desk.cancel(connection_id, fid)
                except DeskError:
                    pass
                if not self.desk.wait_for_login_exit(fid):
                    try:
                        self._update(batch_id, stop_requested=True,
                                     message='有登录窗口尚未结束，已停止后续账号。')
                    except PrivateStateError:
                        pass

    def _run_slots(self, connection_id, batch_id, task_concurrency, slots):
        running = {}
        while True:
            with self._lock:
                batch = self._batch(self.store.read(), batch_id)
                if not (self._closing or self._storage_failed or batch['stop_requested']):
                    active_emails = set(running.values())
                    selected = []
                    for item in batch['items']:
                        if len(running) + len(selected) >= task_concurrency:
                            break
                        email = item['email'].casefold()
                        if item['status'] == 'queued' and email not in active_emails:
                            selected.append(item)
                            active_emails.add(email)
                    if selected:
                        ids = {item['id'] for item in selected}

                        def mark_started(state):
                            now = time.time()
                            for item in self._batch(state, batch_id)['items']:
                                if item['id'] in ids:
                                    item.update(status='running', stage='checking', started_at=now,
                                                message='正在核对最新历史和中转站原账号。')
                        self._save(mark_started)
                        for item in selected:
                            future = slots.submit(self._run_item, connection_id, batch_id, item, task_concurrency)
                            running[future] = item['email'].casefold()
            if not running:
                return
            finished, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in finished:
                future.result()
                del running[future]

    def _run(self, connection_id, batch_id, task_concurrency):
        try:
            with ThreadPoolExecutor(max_workers=task_concurrency, thread_name_prefix='relay-reauth-item') as slots:
                try:
                    self._run_slots(connection_id, batch_id, task_concurrency, slots)
                except Exception:
                    self._fail_storage()
            with self._lock:
                def settle(state):
                    batch = self._batch(state, batch_id)
                    now = time.time()
                    for item in batch['items']:
                        if item['status'] == 'queued':
                            item.update(status='skipped', message='已停止，未操作此账号。', finished_at=now)
                        elif item['status'] == 'running' and self._storage_failed:
                            item.update(status='unknown', message='结果未能保存，请先在中转站核对原账号状态。',
                                        finished_at=now)
                    ok = sum(item['status'] == 'success' for item in batch['items'])
                    message = f'重授权批次已结束。已恢复 {ok} / {len(batch["items"])} 个账号并启用调用。结果已保存。'
                    batch.update(status='interrupted' if self._storage_failed else 'completed',
                                 finished_at=now, message=_STORAGE_ERROR if self._storage_failed else message)
                self._save(settle)
        except Exception:
            self._fail_storage()
        finally:
            self.desk.release_reauthorization(batch_id)

    def stop(self, batch_id, *, cancel_current=False):
        with self._lock:
            batch = self._batch(self.store.read(), batch_id)
            if batch['status'] != 'running':
                return {'batch': self._public(batch)}
            if cancel_current:
                self._cancel_requested = True
                message = '已请求取消正在进行的登录。正在提交的账号会确认结果，后续账号已停止。'
            else:
                message = '已请求停止。正在处理的账号会完成，后续账号已停止。'
            self._update(batch_id, stop_requested=True, message=message)
            self._condition.notify_all()
            return {'batch': self._public(self._batch(self.store.read(), batch_id))}

    def close(self):
        with self._lock:
            self._closing = True
            worker = self._worker
            self._condition.notify_all()
        if worker and worker is not threading.current_thread():
            worker.join(timeout=25)
