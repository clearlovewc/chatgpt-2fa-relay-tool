"""Serial registration tasks with Windows-encrypted, atomic checkpoints."""
from __future__ import annotations

import asyncio
from copy import deepcopy
from datetime import date
from pathlib import Path
import re
import secrets
import threading
import time

from private_state import PrivateStateError, SingleRun, load_private_state, save_private_state
from registration_input import parse_lines
from registration_mail import RegistrationError
from registration_profile import complete_profile, profile_name_error, shanghai_today

REGISTRATION_VERSION = 7


def new_password():
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_!@#"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(24))
        if all(re.search(pattern, value) for pattern in (r"[A-Z]", r"[a-z]", r"[0-9]", r"[-_!@#]")):
            return value


def validate_profile(value):
    if value is None or value == {}:
        return {}
    if not isinstance(value, dict) or set(value) != {"name", "birthdate"}:
        raise RegistrationError("资料应包含姓名和出生日期。", stage="input")
    name, birthdate = value["name"], value["birthdate"]
    if name_error := profile_name_error(name):
        raise RegistrationError(name_error, stage="input")
    try:
        if not isinstance(birthdate, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", birthdate):
            raise ValueError()
        born = date.fromisoformat(birthdate)
        if not date(1900, 1, 1) <= born <= shanghai_today():
            raise ValueError()
    except ValueError:
        raise RegistrationError("请填写真实出生日期，格式为 YYYY-MM-DD。", stage="input") from None
    return {"name": name, "birthdate": birthdate}


class RegistrationManager:
    def __init__(self, path: Path, *, runner=None, operation_path=None):
        self.path = path
        self.operation_path = operation_path or path.parent / "registration.lock"
        self.runner = runner
        self._lock = threading.RLock()
        self._state = {"version": 1, "batches": []}
        self._worker = None
        self._stop = threading.Event()
        self._active = False
        self._closed = False

    def initialize(self):
        with self._lock:
            loaded = load_private_state(self.path)
            if loaded is None:
                return
            if not isinstance(loaded.get("batches"), list):
                raise PrivateStateError("注册历史格式无法识别，请保留原文件。")
            candidate = deepcopy(loaded)
            changed = False
            for batch in candidate["batches"]:
                for item in batch["items"]:
                    if item["status"] in ("running", "queued"):
                        item.update(status="interrupted", message="后台曾停止，已保存已有资料。可继续此任务，无需重新导入。")
                        changed = True
                self._batch_status(batch)
            if changed:
                save_private_state(self.path, candidate)
            self._state = candidate

    def _save(self, candidate):
        save_private_state(self.path, candidate)
        self._state = candidate

    @staticmethod
    def _batch_status(batch):
        statuses = {item["status"] for item in batch["items"]}
        batch["status"] = "running" if statuses & {"queued", "running"} else "completed"

    @staticmethod
    def _public(batch):
        result = {key: batch[key] for key in ("id", "request_id", "created_at", "status")}
        result["items"] = []
        for item in batch["items"]:
            row = {key: item.get(key) for key in ("id", "email", "line_number", "status", "stage", "message", "updated_at")}
            row["has_result"] = item["status"] == "success"
            row["has_credentials"] = bool(item.get("password"))
            row["mode"] = item.get("mode", "registration")
            result["items"].append(row)
        return result

    def snapshot(self):
        with self._lock:
            return {"version": 1, "active": self._active,
                    "batches": [self._public(batch) for batch in reversed(self._state["batches"])]}

    def is_active(self):
        with self._lock:
            return self._active

    def submit(self, lines, request_id, profiles=None, *, default_birthdate=None):
        if not isinstance(request_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,80}", request_id):
            raise RegistrationError("提交标识无效，请刷新页面。", stage="input")
        if not isinstance(lines, str):
            raise RegistrationError("请按每行“邮箱----URL”填写。", stage="input")
        entries, issues = parse_lines(lines)
        if issues:
            message = "；".join((f"第 {issue['line_number']} 行：" if issue["line_number"] else "") + issue["message"] for issue in issues[:8])
            raise RegistrationError(message, stage="input")
        if not entries:
            raise RegistrationError("请至少填写一条“邮箱----URL”。", stage="input")
        if profiles or default_birthdate:
            raise RegistrationError("本功能处理已注册账号，只需邮箱和接码 URL，无需姓名或生日。", stage="input")
        with self._lock:
            previous = next((b for b in self._state["batches"] if b["request_id"] == request_id), None)
            if previous:
                if [(i["email"].casefold(), i["inbox_url"]) for i in previous["items"]] != [(e["email"].casefold(), e["inbox_url"]) for e in entries]:
                    raise RegistrationError("同一提交标识对应的资料发生变化，请重新提交。", stage="input")
                return self._public(previous)
            if self._active or self._closed:
                raise RegistrationError("已有账号任务正在执行，请等待结束。", stage="busy")
            known = {item["email"].casefold() for batch in self._state["batches"] for item in batch["items"]}
            if any(entry["email"].casefold() in known for entry in entries):
                raise RegistrationError("部分邮箱已在任务历史中，请从原任务继续，沿用已保存的密码和 2FA 进度。", stage="input")
            batch = {"id": secrets.token_hex(16), "request_id": request_id, "created_at": time.time(), "status": "running", "items": []}
            for entry in entries:
                batch["items"].append({**entry, "id": secrets.token_hex(16), "password": new_password(),
                    "mode": "account_setup", "status": "queued", "stage": "queued",
                    "message": "等待开始。", "updated_at": time.time(), "checkpoint": {}})
            operation = SingleRun(self.operation_path)
            operation.__enter__()
            try:
                candidate = deepcopy(self._state)
                candidate["batches"].append(batch)
                self._save(candidate)
                self._launch(batch["id"], operation)
            except BaseException:
                operation.__exit__(None, None, None)
                raise
            return self._public(batch)

    def _find(self, state, task_id):
        for batch in state["batches"]:
            for item in batch["items"]:
                if item["id"] == task_id:
                    return batch, item
        raise RegistrationError("注册任务不存在。", stage="missing")

    def _update(self, task_id, **changes):
        with self._lock:
            candidate = deepcopy(self._state)
            batch, item = self._find(candidate, task_id)
            item.update(changes, updated_at=time.time())
            self._batch_status(batch)
            self._save(candidate)

    def resume(self, task_id, profile=None, *, default_birthdate=None):
        if profile or default_birthdate:
            raise RegistrationError("本功能处理已注册账号，只需沿用原任务，无需姓名或生日。", stage="input")
        with self._lock:
            if self._active or self._closed:
                raise RegistrationError("已有账号任务正在执行，请等待结束。", stage="busy")
            candidate = deepcopy(self._state)
            batch, item = self._find(candidate, task_id)
            if item["status"] == "success":
                raise RegistrationError("此任务已经验证成功，可直接读取已保存结果。", stage="input")
            item["mode"] = "account_setup"
            operation = SingleRun(self.operation_path)
            operation.__enter__()
            try:
                item.update(status="queued", message="将继续原任务，沿用已保存的密码及 2FA 资料。")
                self._batch_status(batch)
                self._save(candidate)
                self._launch(batch["id"], operation)
            except BaseException:
                operation.__exit__(None, None, None)
                raise
            return {"batch": self._public(batch)}

    def _launch(self, batch_id, operation):
        self._stop.clear()
        self._active = True
        self._worker = threading.Thread(target=self._run, args=(batch_id, operation), daemon=True, name="registration-queue")
        self._worker.start()

    def _run(self, batch_id, operation):
        try:
            if self.runner is None:
                from account_setup_browser import run_account_setup
                runner = run_account_setup
            else:
                runner = self.runner
            while not self._stop.is_set():
                with self._lock:
                    batch = next(b for b in self._state["batches"] if b["id"] == batch_id)
                    task = next((deepcopy(i) for i in batch["items"] if i["status"] == "queued"), None)
                if task is None:
                    break
                task_id = task["id"]
                self._update(task_id, status="running", stage="starting", message="正在准备为已注册账号设置密码和 2FA。")

                def progress(stage, message):
                    self._update(task_id, stage=stage, message=message)

                def checkpoint(changes):
                    task["checkpoint"].update(changes)
                    self._update(task_id, checkpoint=deepcopy(task["checkpoint"]))

                try:
                    result = asyncio.run(runner(task, progress, checkpoint, self._stop.is_set))
                    if (not isinstance(result, dict) or result.get("email", "").casefold() != task["email"].casefold()
                            or result.get("password_verified") is not True or result.get("totp_verified") is not True
                            or not re.fullmatch(r"[A-Z2-7]{24,128}", str(result.get("secret", "")))):
                        raise RegistrationError("设置步骤已运行，但密码或 2FA 尚未验证成功，暂不交付成功结果。", stage="verification")
                    self._update(task_id, status="success", stage="verified", message="邮箱、密码和 2FA 已验证，结果已保存。", result=result)
                except RegistrationError as exc:
                    self._update(task_id, status=exc.status, stage=exc.stage, message=exc.message)
                    if exc.status in ("needs_verification", "interrupted"):
                        self._stop.set()
                except PrivateStateError:
                    self._stop.set()
                    break
                except Exception:
                    self._update(task_id, status="failed", message="当前账号设置步骤发生异常，已保留恢复资料。请从这条任务继续。")
        finally:
            try:
                with self._lock:
                    candidate = deepcopy(self._state)
                    batch = next(b for b in candidate["batches"] if b["id"] == batch_id)
                    for item in batch["items"]:
                        if item["status"] in ("running", "queued"):
                            item.update(status="interrupted", message="任务已暂停，已有资料保留。可从这里继续。")
                    self._batch_status(batch)
                    self._save(candidate)
            finally:
                operation.__exit__(None, None, None)
                with self._lock:
                    self._active = False

    def stop(self, batch_id):
        with self._lock:
            if not any(b["id"] == batch_id for b in self._state["batches"]):
                raise RegistrationError("注册批次不存在。", stage="missing")
            # Only the currently running batch can be interrupted.
            if any(b["id"] == batch_id and b["status"] == "running" for b in self._state["batches"]):
                self._stop.set()
            return {"message": "已请求暂停，当前步骤结束后保留进度。"}

    def credentials(self, task_id):
        with self._lock:
            _, item = self._find(self._state, task_id)
            checkpoint = item["checkpoint"]
            return {"email": item["email"], "password": item["password"],
                    "secret": item.get("result", {}).get("secret") or checkpoint.get("enrollment", {}).get("secret", ""),
                    "verified": item["status"] == "success", "stage": item["stage"]}

    def results(self, batch_id):
        with self._lock:
            batch = next((b for b in self._state["batches"] if b["id"] == batch_id), None)
            if not batch:
                raise RegistrationError("注册批次不存在。", stage="missing")
            lines = [f"{i['email']}----{i['password']}----{i['result']['secret']}" for i in batch["items"] if i["status"] == "success"]
            return {"text": "\n".join(lines), "count": len(lines)}

    def close(self):
        self._closed = True
        self._stop.set()
        if self._worker:
            self._worker.join(timeout=20)
