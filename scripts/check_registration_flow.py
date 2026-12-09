"""Registration regression checks; all account and mailbox traffic is synthetic."""
import asyncio
import json
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
from fastapi.testclient import TestClient
from private_state import load_private_state, save_private_state
from registration_mail import MailboxReader, RegistrationError, codes_from_text
from registration_manager import RegistrationManager, validate_profile
from registration_profile import age_on, shanghai_today
from datetime import date
from relay_desk import RelayDesk
from relay_sites import RelaySiteStore
from web_tool import create_app


SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


class MailChecks(unittest.IsolatedAsyncioTestCase):
    async def test_receiver_json_data_code_preserves_freshness_and_rejects_errors(self):
        def envelope(code):
            return json.dumps({'code':0,'message':'success','data':{'code':code}})
        self.assertEqual(codes_from_text(envelope('012345')), {'012345'})
        self.assertEqual(codes_from_text(json.dumps({'code':200,'message':'ok','data':{'code':'012345','otp':'654321'}})), {'012345','654321'})
        for response in ({'code':403,'message':'success','data':{'code':'012345'}},
                         {'success':False,'code':0,'data':{'code':'012345'}},
                         {'code':123456,'message':'error','data':None},
                         {'message':'pending','data':{'code':'012345'}}):
            self.assertEqual(codes_from_text(json.dumps(response)), set())
        values = iter([envelope('012345'), envelope('012345'), envelope('654321')])
        reader = MailboxReader('https://mail.example.test/json', interval=.001, timeout=.1,
            transport=httpx.MockTransport(lambda r:httpx.Response(200,text=next(values),headers={'Content-Type':'application/json'})))
        try:
            baseline = await reader.baseline()
            self.assertEqual(await reader.wait_new(baseline,lambda:False),'654321')
            self.assertNotIn('012345',str(baseline))
        finally:
            await reader.close()

    async def test_fresh_only_plain_and_html(self):
        self.assertEqual(codes_from_text("123456"), {"123456"})
        self.assertEqual(codes_from_text('<script>111111</script><p>OpenAI 验证码 <b>234567</b></p>'), {"234567"})
        values = iter(["111111", "111111", "<p>OpenAI code 222222</p>"])
        reader = MailboxReader("https://mail.example.test/code?signature=a----b", interval=.001, timeout=.1,
            transport=httpx.MockTransport(lambda r: httpx.Response(200, text=next(values))))
        try:
            baseline = await reader.baseline()
            self.assertEqual(await reader.wait_new(baseline, lambda: False), "222222")
            self.assertNotIn("111111", str(baseline))
        finally:
            await reader.close()

    async def test_stale_ambiguous_and_redirect_never_used(self):
        for text in ("111111", "OpenAI verification codes 222222 333333"):
            reader = MailboxReader("https://mail.example.test/code", interval=.001, timeout=.01,
                transport=httpx.MockTransport(lambda r: httpx.Response(200, text=text)))
            try:
                with self.assertRaises(RegistrationError):
                    await reader.wait_new({"digest": "old", "codes": [__import__('hashlib').sha256(b'111111').hexdigest()]}, lambda: False)
            finally:
                await reader.close()
        reader = MailboxReader("https://mail.example.test/code", transport=httpx.MockTransport(lambda r: httpx.Response(302, headers={"Location":"https://elsewhere.example.test"})))
        try:
            with self.assertRaisesRegex(RegistrationError, "HTTP 302"):
                await reader.baseline()
        finally:
            await reader.close()


class QueueChecks(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.release = threading.Event()
        self.calls = []

    def tearDown(self):
        self.release.set()
        if hasattr(self, "manager"):
            self.manager.close()
        self.temporary.cleanup()

    def wait(self):
        deadline = time.monotonic() + 8
        while self.manager.is_active() and time.monotonic() < deadline:
            time.sleep(.02)
        self.assertFalse(self.manager.is_active())

    async def runner(self, task, progress, checkpoint, stopped):
        persisted = load_private_state(self.manager.path)
        saved = next(item for batch in persisted['batches'] for item in batch['items'] if item['id'] == task['id'])
        self.assertEqual(saved['password'], task['password'])
        self.assertEqual(task['mode'], 'account_setup')
        self.calls.append(task["email"])
        await asyncio.to_thread(self.release.wait, 3)
        if task["email"].startswith("fail"):
            raise RegistrationError("模拟验证码错误。", stage="mailbox")
        checkpoint({"enrollment": {"secret": SECRET}})
        return {"email":task["email"], "secret":SECRET, "password_verified":True, "totp_verified":True}

    def test_failure_continues_idempotence_encryption_and_restart(self):
        self.manager = RegistrationManager(self.root / "registration.dpapi", runner=self.runner)
        self.manager.initialize()
        lines = "fail@example.test----https://mail.example.test/private-one\n\nok@example.test----https://mail.example.test/private-two"
        batch = self.manager.submit(lines, "request_identifier_001")
        self.assertEqual(batch["task_concurrency"], 1)
        again = self.manager.submit(lines, "request_identifier_001")
        self.assertEqual(batch["id"], again["id"])
        public = str(self.manager.snapshot())
        self.assertNotIn("private-one", public)
        self.assertNotIn("password", public)
        with self.assertRaisesRegex(RegistrationError, "任务正在执行"):
            self.manager.submit("other@example.test----https://mail.example.test/other", "request_identifier_002")
        self.release.set();self.wait()
        self.assertEqual(self.calls, ["fail@example.test", "ok@example.test"])
        result = self.manager.results(batch["id"])
        self.assertEqual(result["count"], 1)
        self.assertTrue(result["text"].startswith("ok@example.test----"))
        with self.assertRaisesRegex(RegistrationError, "已经验证成功"):
            self.manager.resume(batch["items"][1]["id"])
        self.assertEqual(self.manager.results(batch["id"]), result)
        raw = self.manager.path.read_bytes()
        self.assertNotIn(b"private-one", raw)
        self.assertNotIn(SECRET.encode(), raw)
        recovered = RegistrationManager(self.manager.path, runner=self.runner)
        recovered.initialize()
        self.assertEqual(recovered.results(batch["id"]), result)
        self.assertEqual(recovered.snapshot()["batches"][0]["items"][1]["line_number"], 3)
        before = deepcopy(self.manager._state["batches"][0]["items"][0])
        self.manager.resume(before["id"])
        self.wait()
        after = self.manager._state["batches"][0]["items"][0]
        self.assertEqual(after["password"], before["password"])
        self.assertNotIn('profile', after)
        self.assertNotIn('profile', recovered._state['batches'][0]['items'][0])

    def test_name_input_rejects_digits_and_whitespace(self):
        for name in ("Member2", "Member２", "Two Words", "Two\u00a0Words", " Name", "Name\t"):
            with self.subTest(name=name), self.assertRaisesRegex(RegistrationError, "姓名不能包含数字或空格"):
                validate_profile({"name": name, "birthdate": "1998-05-15"})
        for name in ("李小雨", "Anna-Maria", "Élodie"):
            with self.subTest(name=name):
                self.assertEqual(validate_profile({"name": name, "birthdate": "1998-05-15"})["name"], name)

    def test_legacy_registration_resumes_as_account_setup_and_preserves_credentials(self):
        self.manager = RegistrationManager(self.root / "registration.dpapi", runner=self.runner)
        email = "fail@example.test"
        profile = {"name": "TestMember", "birthdate": "1998-05-15"}
        batch = self.manager.submit(f"{email}----https://mail.example.test/one", "legacy_setup_example_001")
        task_id = batch["items"][0]["id"]
        self.release.set()
        self.wait()

        checkpoint = {"enrollment": {"secret": SECRET}}
        for legacy_name in ("Member2026", "123 ２"):
            with self.subTest(name=legacy_name):
                legacy_profile = {**profile, "name": legacy_name}
                self.manager._update(task_id, mode='registration', profile=legacy_profile, checkpoint=checkpoint)
                before = deepcopy(self.manager._state["batches"][0]["items"][0])
                self.manager.resume(task_id)
                self.wait()
                saved = load_private_state(self.manager.path)["batches"][0]["items"][0]
                self.assertEqual(saved['mode'], 'account_setup')
                self.assertEqual(saved["profile"], legacy_profile)
                for field in ("password", "checkpoint"):
                    self.assertEqual(saved[field], before[field])

        self.assertEqual(self.calls, [email, email, email])

    def test_unverified_runner_cannot_produce_success(self):
        async def incomplete(task, *args):
            return {"email":task["email"],"secret":SECRET,"password_verified":True,"totp_verified":False}
        self.manager = RegistrationManager(self.root / "registration.dpapi", runner=incomplete)
        batch = self.manager.submit("one@example.test----https://mail.example.test/one", "request_identifier_003")
        self.wait()
        self.assertEqual(self.manager.results(batch["id"])["count"], 0)
        item = self.manager.snapshot()["batches"][0]["items"][0]
        self.assertEqual(item["status"], "failed")
        self.assertIn("尚未验证", item["message"])

    def test_website_verification_pauses_remaining_queue(self):
        async def challenge(task, *args):
            self.calls.append(task['email'])
            raise RegistrationError('模拟官网验证尚未完成。', status='needs_verification', stage='website_verification')
        self.manager = RegistrationManager(self.root/'registration.dpapi', runner=challenge)
        batch = self.manager.submit('first@example.test----https://mail.example.test/one\nnext@example.test----https://mail.example.test/two', 'request_challenge_001')
        self.wait()
        self.assertEqual(self.calls, ['first@example.test'])
        self.assertEqual([i['status'] for i in self.manager.snapshot()['batches'][0]['items']], ['needs_verification', 'interrupted'])
        self.assertEqual(self.manager.results(batch['id'])['count'], 0)

    def test_browser_closed_preserves_checkpoint_and_pauses_remaining_queue(self):
        diagnostic = {"failure": {"reason": "browser_closed"}}
        saved_checkpoint = {"password_registered": True, "browser_diagnostic": diagnostic}

        async def browser_closed(task, progress, checkpoint, stopped):
            self.calls.append(task["email"])
            if task["email"] == "first@example.test":
                checkpoint(saved_checkpoint)
                raise RegistrationError(
                    "注册浏览器窗口已关闭。", status="interrupted", stage="browser_closed"
                )
            return {"email": task["email"], "secret": SECRET,
                    "password_verified": True, "totp_verified": True}

        self.manager = RegistrationManager(self.root / "registration.dpapi", runner=browser_closed)
        lines = "first@example.test----https://mail.example.test/one\nnext@example.test----https://mail.example.test/two"
        batch = self.manager.submit(lines, "request_browser_closed_001")
        self.wait()

        self.assertEqual(self.calls, ["first@example.test"])
        saved = load_private_state(self.manager.path)
        first, following = saved["batches"][0]["items"]
        self.assertEqual((first["status"], first["stage"]), ("interrupted", "browser_closed"))
        self.assertEqual(first["checkpoint"], saved_checkpoint)
        self.assertEqual((following["status"], following["stage"]), ("interrupted", "queued"))
        self.assertEqual(following["checkpoint"], {})
        self.assertEqual(self.manager.results(batch["id"])["count"], 0)

    def test_parallel_slots_skip_busy_mailboxes_and_refill_after_failure(self):
        second_slot = threading.Event()
        release_failure = threading.Event()
        refilled = threading.Event()
        active = set()
        peak = 0

        async def runner(task, *_):
            nonlocal peak
            name = task["email"].split("@")[0]
            self.calls.append(name)
            active.add(name)
            peak = max(peak, len(active))
            try:
                if name == "first":
                    await asyncio.to_thread(self.release.wait, 5)
                elif name == "same-inbox":
                    self.assertNotIn("first", active)
                elif name == "fails":
                    second_slot.set()
                    await asyncio.to_thread(release_failure.wait, 5)
                    raise RegistrationError("模拟验证码有误", stage="mailbox")
                elif name == "next":
                    self.assertIn("first", active)
                    refilled.set()
                return {"email": task["email"], "secret": SECRET, "password_verified": True, "totp_verified": True}
            finally:
                active.remove(name)

        self.manager = RegistrationManager(self.root / "registration.dpapi", runner=runner)
        lines = "\n".join(("first@example.test----https://mail.example.test/shared",
                           "same-inbox@example.test----https://MAIL.example.test:443/shared#entry",
                           "fails@example.test----https://mail.example.test/unique",
                           "next@example.test----https://mail.example.test/other"))
        batch = self.manager.submit(lines, "request_parallel_slots", task_concurrency=2)
        try:
            self.assertEqual(batch["task_concurrency"], 2)
            self.assertTrue(second_slot.wait(3))
            self.assertEqual(self.calls, ["first", "fails"])
            with self.assertRaisesRegex(RegistrationError, "同一提交标识"):
                self.manager.submit(lines, "request_parallel_slots", task_concurrency=3)
            release_failure.set()
            self.assertTrue(refilled.wait(3))
            self.assertEqual(self.calls, ["first", "fails", "next"])
        finally:
            release_failure.set()
            self.release.set()
        self.wait()
        self.assertEqual(peak, 2)
        self.assertEqual(self.calls, ["first", "fails", "next", "same-inbox"])
        states = self.manager.snapshot()["batches"][0]["items"]
        self.assertEqual([item["status"] for item in states], ["success", "success", "failed", "success"])
        exported = self.manager.results(batch["id"])["text"].splitlines()
        self.assertEqual([line.split("----")[0] for line in exported],
                         ["first@example.test", "same-inbox@example.test", "next@example.test"])

    def test_parallel_pause_and_storage_failure_allow_checkpoint_resume(self):
        for moment in ("explicit_stop", "website_verification", "storage_failure"):
            with self.subTest(moment=moment):
                self.release.clear()
                self.calls.clear()
                first_run = threading.Event()
                second_run = threading.Event()
                path = self.root / f"{moment}.dpapi"
                failure_active = False

                async def runner(task, progress, checkpoint, stopped):
                    name = task["email"].split("@")[0]
                    self.calls.append(name)
                    if name == "first" and task["checkpoint"].get("password_registered"):
                        self.assertEqual(task["password"], original_password)
                        return {"email": task["email"], "secret": SECRET, "password_verified": True, "totp_verified": True}
                    checkpoint({"password_registered": True})
                    if name == "first":
                        first_run.set()
                        await asyncio.to_thread(second_run.wait, 4)
                        await asyncio.to_thread(self.release.wait, 4)
                        if moment == "website_verification":
                            raise RegistrationError("模拟网站验证超时", status="needs_verification", stage="website_verification")
                        if moment == "storage_failure":
                            checkpoint({"undurable": True})
                    else:
                        second_run.set()
                    while not stopped():
                        await asyncio.sleep(.005)
                    raise RegistrationError("模拟保留进度并停止", status="interrupted", stage="paused")

                def save(location, data):
                    if failure_active:
                        raise OSError("offline storage failure")
                    return save_private_state(location, data)

                self.manager = RegistrationManager(path, runner=runner)
                with patch('registration_manager.save_private_state', side_effect=save):
                    try:
                        lines = "\n".join(f"{name}@example.test----https://mail.example.test/{name}"
                                          for name in ("first", "second", "queued"))
                        batch = self.manager.submit(lines, f"request_pause_{moment}", task_concurrency=2)
                        self.assertTrue(first_run.wait(3))
                        self.assertTrue(second_run.wait(3))
                        saved = load_private_state(path)["batches"][0]["items"]
                        original_password = saved[0]["password"]
                        if moment == "explicit_stop":
                            self.manager.stop(batch["id"])
                        if moment == "storage_failure":
                            failure_active = True
                        self.release.set()
                        self.wait()
                        self.assertEqual(self.calls, ["first", "second"])
                        items = self.manager.snapshot()["batches"][0]["items"]
                        first_status = "needs_verification" if moment == "website_verification" else "interrupted"
                        self.assertEqual([item["status"] for item in items], [first_status, "interrupted", "interrupted"])
                        recorded = load_private_state(path)["batches"][0]["items"]
                        self.assertEqual(recorded[0]["checkpoint"], {"password_registered": True})
                        self.assertEqual(recorded[2]["checkpoint"], {})
                        failure_active = False
                        self.manager.resume(items[0]["id"])
                        self.wait()
                        self.assertEqual(self.calls, ["first", "second", "first"])
                        self.assertEqual(self.manager.results(batch["id"])["count"], 1)
                    finally:
                        failure_active = False
                        self.release.set()
                        self.manager.close()

    def test_api_auth_local_queue_and_mutual_exclusion(self):
        desk = RelayDesk(site_store=RelaySiteStore(self.root / "sites.dpapi"))
        app = create_app(history_path=self.root/"history.dpapi", result_path=self.root/"result.txt",
                         checkpoint_dir=self.root/"checkpoints", relay_desk=desk,
                         registration_path=self.root/"registrations.dpapi", registration_runner=self.runner)
        with TestClient(app, base_url="http://127.0.0.1:5033") as client:
            self.manager = app.state.registration
            self.assertEqual(client.get("/api/registration").status_code, 401)
            boot = client.get("/api/bootstrap").json()
            self.assertEqual(boot["registration_version"], 8)
            client.headers["x-local-token"] = boot["token"]
            payload = {"lines":"api@example.test----https://mail.example.test/private", "request_id":"request_identifier_api"}
            rejected = client.post("/api/registration/batches", json={**payload, "profiles": {
                "api@example.test": {"name": "Invalid 1", "birthdate": "1998-05-15"},
            }})
            self.assertEqual(rejected.status_code, 422)
            self.assertIn("无需姓名或生日", rejected.text)
            for bad_concurrency in (0, 21, True, 1.5, "3"):
                rejected = client.post("/api/registration/batches", json={**payload, "task_concurrency": bad_concurrency})
                self.assertEqual(rejected.status_code, 422)
            self.assertFalse(self.manager.snapshot()["batches"])
            payload["task_concurrency"] = 2
            response = client.post("/api/registration/batches", json=payload)
            self.assertEqual(response.status_code, 202, response.text)
            self.assertEqual(response.json()["batch"]["task_concurrency"], 2)
            same = client.post("/api/registration/batches", json=payload)
            self.assertEqual(same.json()["batch"]["id"], response.json()["batch"]["id"])
            self.assertTrue(app.state.watch._busy())
            blocked = client.post("/api/batches", json={"lines":"dummy@example.test----not-a-real-password----JBSWY3DPEHPK3PXP"})
            self.assertEqual(blocked.status_code, 409)
            self.release.set();self.wait()
            rows = client.get("/api/registration").json()["batches"][0]["items"]
            self.assertTrue(rows[0]["has_result"])
            self.assertNotIn("private", str(rows))


if __name__ == "__main__":
    unittest.main(verbosity=2)
