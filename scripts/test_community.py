import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github"))
import announce_pr as pr
import announce_release as release


class CommunityTests(unittest.TestCase):
    def test_owner_panel_announcement_is_one_photo_per_topic_on_retry(self):
        tag = "v0.8.0"
        item = {"id": 123, "body": "notes", "tag_name": tag,
                "html_url": f"https://github.com/RsNest/mtevil/releases/tag/{tag}"}
        sent = []

        def metadata(endpoint, payload=None):
            if payload is not None:
                item.update(payload)
            return dict(item)

        def deliver(token, payload, photo, receipt):
            self.assertTrue(photo.startswith(b"\xff\xd8"))
            self.assertLessEqual(len(payload["text"].encode("utf-16-le")), 2048)
            self.assertIn("mtevilctl panel", payload["text"])
            self.assertIn("HTTPS", payload["text"])
            self.assertIn("продление", payload["text"])
            self.assertIn("mtevilctl update", payload["text"])
            sent.append(payload.get("message_thread_id"))
            receipt.update(message_thread_id=sent[-1], photo=True, caption=payload["text"])
            return "sent", str(100 + len(sent))

        with patch.dict(release.os.environ, {
                "GITHUB_REPOSITORY": "RsNest/mtevil", "TELEGRAM_CHAT_ID": "@mtevil_chat",
                "TELEGRAM_MESSAGE_THREAD_ID": "22", "TELEGRAM_BOT_TOKEN": "fixture",
        }, clear=True), patch.object(release, "github_api", side_effect=metadata), \
                patch.object(release, "send_payload", side_effect=deliver), \
                patch.object(release, "pin_telegram_message", return_value=(True, "")) as pin:
            self.assertEqual(release.announce_all(tag), 0)
            self.assertEqual(release.announce_all(tag), 0)
            self.assertEqual(sent, [22, None])
            pin.assert_called_once_with("fixture", "@mtevil_chat", "101")
            self.assertEqual(item["body"].count("mtevil-telegram-announced"), 2)

    def message(self, body="", draft=False):
        event = {"number": 36, "pull_request": {
            "title": "TCP & WS <b>fix</b> @spam", "body": body,
            "user": {"login": "contributor"}, "draft": draft,
        }}
        return pr.payload(event, "@mtevil_chat")

    def test_general(self):
        msg = self.message("## Что изменилось\r\n- Один\r\n- Два\r\n- Три\r\n- Четыре\n## Тесты\n- Пять")
        self.assertNotIn("message_thread_id", msg)
        self.assertIn("Новый PR #36", msg["text"])
        self.assertIn("Один\n• Два\n• Три", msg["text"])
        self.assertNotIn("Четыре", msg["text"])
        self.assertEqual(msg["reply_markup"]["inline_keyboard"][0][0]["url"],
                         "https://github.com/RsNest/mtevil/pull/36")
        self.assertEqual(release.telegram_payload("group", 22, "text", "url")["message_thread_id"], 22)

    def test_untrusted_description(self):
        text = self.message("## Summary\n<!--\n- hidden\n-->\n- [fix](https://example.org) & <i>check</i>\n"
                            "- [x] checklist\n- @someone t.me/spam\n## Tests\n- ignore")["text"]
        self.assertIn("fix &amp; check", text)
        self.assertIn("TCP &amp; WS fix", text)
        for word in ("hidden", "https:", "<i>", "checklist", "ignore", "@", "t.me"):
            self.assertNotIn(word, text)

    def test_empty_and_large(self):
        self.assertIn("Черновик PR", self.message(None, True)["text"])
        self.assertLess(len(self.message("- " + "copy " * 12000)["text"]), 1000)
        self.assertEqual(pr.changes("## Проверки\n- cargo test"), [])

    def test_prose(self):
        self.assertEqual(pr.changes("## Что изменилось\nУскорили запуск.\n## Тесты\n- private"), ["Ускорили запуск."])

    def test_pin_diagnostic(self):
        from io import BytesIO
        from urllib.error import HTTPError

        error = HTTPError("url", 400, "", {}, BytesIO(b'{"description":"No rights: dummy"}'))
        with patch.object(release, "urlopen", side_effect=error):
            self.assertEqual(release.pin_telegram_message("dummy", "group", "53"),
                             (False, "Telegram HTTP 400 (No rights: [redacted])"))

    def test_telegram_delivery(self):
        with patch.object(release, "urlopen") as post:
            reply = post.return_value.__enter__.return_value
            reply.read.return_value = b'{"ok":true,"result":{"message_id":53}}'
            self.assertEqual(release.send_payload("dummy", self.message()), ("sent", "53"))
            self.assertNotIn("message_thread_id", json.loads(post.call_args.args[0].data))
            reply.read.return_value = b'{"ok":true}'
            self.assertEqual(release.send_payload("dummy", self.message())[0], "unknown")


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.pull = {"number": 38, "state": "open", "base": {"ref": "main", "repo": {"full_name": "RsNest/mtevil"}},
                     "head": {"repo": {"id": 42}, "ref": "fix"}, "user": {"login": "dev", "id": 123},
                     "draft": False, "title": "Config & update", "body": "- Preserve settings"}
        self.run = {"pull_requests": [{"number": 38}], "head_repository": {"id": 42, "owner": {"login": "dev"}},
                    "head_branch": "fix"}
        self.event = {"workflow_run": self.run}

    def test_rsnest_pr_never_reaches_telegram(self):
        self.pull["user"] = {"login": "renamed", "id": 211925017}
        self.run["id"] = 1234
        for test in (False, True):
            replies = [{"display_title": "Verify PR 38"}, self.pull] if test else [self.pull]
            with self.subTest(test=test), patch.object(pr, "github_api", side_effect=replies), \
                    patch.object(pr, "send_payload") as send, patch.object(pr, "delete_test_message") as remove:
                pr.announce(self.event, "dummy", "chat", test)
                send.assert_not_called()
                remove.assert_not_called()

    def test_normal_announcement_stays(self):
        with patch.object(pr, "github_api", return_value=self.pull), \
                patch.object(pr, "send_payload", return_value=("sent", "123")) as send, \
                patch.object(pr, "delete_test_message") as remove:
            pr.announce(self.event, "dummy", "chat", False)
            self.assertNotIn("disable_notification", send.call_args.args[1])
            remove.assert_not_called()

    def test_fork_and_wrong_head(self):
        self.run["pull_requests"] = []
        with patch.object(pr, "github_api", side_effect=[[self.pull], self.pull]):
            self.assertEqual(pr.resolve_pr(self.event, False)["number"], 38)
        self.run["head_repository"]["id"] = 99
        with patch.object(pr, "github_api", side_effect=[[self.pull], self.pull]), self.assertRaises(SystemExit):
            pr.resolve_pr(self.event, False)

    def test_manual_removes_own_message_even_on_mismatch(self):
        self.run["id"] = 1234
        with patch.object(pr, "github_api", side_effect=[{"display_title": "Verify PR 38"}, self.pull]), \
                patch.object(release, "urlopen") as post, patch.object(pr, "delete_test_message") as remove:
            post.return_value.__enter__.return_value.read.return_value = b'{"ok":true,"result":{"message_id":124,"text":"wrong"}}'
            with self.assertRaises(SystemExit):
                pr.announce(self.event, "dummy", "chat", True)
            remove.assert_called_once_with("dummy", "chat", 124)
