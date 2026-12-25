import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github"))
import announce_pr as pr
import announce_release as release


class CommunityTests(unittest.TestCase):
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
