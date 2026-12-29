import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("announce", Path(__file__).resolve().parents[1] / ".github/announce_release.py")
bot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bot)


class AnnouncementTests(unittest.TestCase):
    def test_empty_announcement_never_sets_a_marker_or_contacts_telegram(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import patch
        env = dict(TELEGRAM_BOT_TOKEN="fixture", TELEGRAM_CHAT_ID="@mtevil_chat",
                   TELEGRAM_MESSAGE_THREAD_ID="22", GITHUB_REPOSITORY="RsNest/mtevil")
        for body in ("", "# Пустой релиз\n<!-- internal -->",
                     "## Проверка\n- Шаг 1\n## Откат\nСтарая версия",
                     "## New Contributors\n- @someone made their first contribution",
                     "![Обложка](https://example.org/cover.jpg)",
                     "## Коротко\n- **Full Changelog**: https://example.org",
                     "## Коротко\n- ---\n- ###", "## Как проверить\n- Попробуйте",
                     "## Изменения\n- ... Пункт.", "- `mtevilctl update`",
                     "- https://example.org", "- [ ](https://example.org)"):
            release = {"id": 99, "draft": False, "body": body, "html_url": "https://example.org"}
            with self.subTest(body=body), patch.dict(bot.os.environ, env), \
                    patch.object(bot, "github_api", return_value=release) as api, \
                    patch.object(bot, "send_payload", return_value=("unknown", "mock")) as post, \
                    patch.object(bot, "send_telegram", return_value=("unknown", "mock")) as send, \
                    patch.object(bot, "pin_telegram_message") as pin:
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(bot.announce_all("v99.9.9"), 1)
                self.assertIn("Коротко", output.getvalue())
                self.assertEqual(api.call_count, 2)
                for call in api.call_args_list:
                    self.assertEqual(call.args, ("repos/RsNest/mtevil/releases/tags/v99.9.9",))
                post.assert_not_called()
                send.assert_not_called()
                pin.assert_not_called()

    def test_release_needs_at_least_one_visible_change(self):
        with self.assertRaises(ValueError):
            bot.build_message("v99.9.9", {"body": "# Пустой релиз"})
        with self.assertRaises(ValueError):
            bot.build_message("v99.9.9", {"body": "## Коротко\n- A" + "&" * 399 + "\n- B" + "&" * 399})
        for item in ("**HTTPS для панели** теперь работает на IP.", "HTTP/2 теперь работает."):
            self.assertIn("HTTP", bot.build_message("v99.9.9", {"body": "- " + item}))
        notes = "## Изменения\nИсправили загрузку. Технические подробности.\n\n## Проверка\nНе публиковать"
        message = bot.build_message("v99.9.9-rc.1", {"body": notes})
        self.assertIn("• Исправили загрузку.", message)
        self.assertNotIn("подробности", message)
        self.assertNotIn("Не публиковать", message)
        self.assertIn("update --prerelease", message)

    def test_telegram_credit(self):
        text = bot.build_message("v0.5.2", {})
        self.assertEqual(text.count("@konstpic"), 1)
        self.assertIn("PR #36", text)
        self.assertIn("WebSocket", text)
        self.assertNotIn("@konstpic", bot.build_message("v0.5.1", {}))

    def test_summary(self):
        text = bot.build_message("v0.4.3", {})
        self.assertIn("mtevilctl doctor", text)
        self.assertIn("mtevilctl traffic", text)
        self.assertEqual(text.count("mtevilctl update"), 1)
        self.assertNotIn("ClientHello", text)
        self.assertEqual(text.count("•"), 4)

    def test_prose(self):
        text = bot.build_message("v0.4.2", {})
        self.assertIn("150 мс", text)
        self.assertIn("Длительные загрузки", text)
        self.assertNotIn("Как проверить", text)

    def test_mixed(self):
        text = bot.build_message("v99.1.1-beta.1", {"body": """# Demo
## Изменения
Работает <быстрее> &
стабильнее.

- **Поддержка** `--json`
- Новое by @someone in https://example.org/
<!-- private -->
## Как обновиться
```bash
private
```"""})
        self.assertIn("&lt;быстрее&gt; &amp; стабильнее.", text)
        self.assertIn("<b>Поддержка</b> <code>--json</code>", text)
        self.assertIn("update --prerelease", text)
        self.assertNotIn("private", text)
        self.assertNotIn("@someone", text)

    def test_length(self):
        text = bot.build_message("v99.2.1", {"body": ("## Изменения\n" + "а" * 800 + "\n") * 20})
        self.assertLessEqual(len(text), bot.TELEGRAM_MAX_LEN)
        self.assertIn("•", text)
        self.assertTrue(text.endswith("mtevilctl update</code>"))

    def test_release_photo_and_topic(self):
        import json
        from email.parser import BytesParser
        from email.policy import default
        text = bot.build_message("v0.6.0", {})
        self.assertLessEqual(len(text.encode("utf-16-le")), 2048)
        self.assertIn("Flow", text)
        self.assertIn("Smart", text)
        photo = (bot.NOTES_DIR / "v0.6.0.jpg").read_bytes()
        self.assertTrue(photo.startswith(b"\xff\xd8"))
        payload = bot.telegram_payload("group", 22, text, "https://github.com/RsNest/mtevil")
        request = bot.photo_request("dummy", payload, photo)
        self.assertTrue(request.full_url.endswith("/sendPhoto"))
        head = f"Content-Type: {request.get_header('Content-type')}\r\n\r\n".encode()
        message = BytesParser(policy=default).parsebytes(head + request.data)
        fields = {p.get_param("name", header="content-disposition"): p.get_payload(decode=True)
                  for p in message.iter_parts()}
        self.assertEqual(fields["photo"], photo)
        self.assertEqual(fields["caption"].decode(), text)
        self.assertEqual(fields["message_thread_id"], b"22")
        self.assertEqual(json.loads(fields["reply_markup"]), payload["reply_markup"])
        self.assertNotIn("text", fields)


class ReleaseDestinationTests(unittest.TestCase):
    def test_partial_delivery_and_retry(self):
        from unittest.mock import patch
        release = {"id": 1, "body": "notes", "html_url": "https://github.com/RsNest/mtevil"}
        def api(endpoint, payload=None):
            if payload:
                release.update(payload)
            return release.copy()

        calls = []
        def send(token, payload, *, photo, receipt):
            self.assertTrue(photo.startswith(b"\xff\xd8"))
            self.assertLessEqual(len(payload["text"].encode("utf-16-le")), 2048)
            self.assertIn("flow auto 90", payload["text"])
            calls.append(payload)
            if len(calls) == 2:
                return "rejected", "test rejection"
            receipt.update(photo=[{}], caption="v0.7.0", message_thread_id=payload.get("message_thread_id"))
            return "sent", "123"

        env = dict(TELEGRAM_BOT_TOKEN="test", TELEGRAM_CHAT_ID="@mtevil_chat",
                   TELEGRAM_MESSAGE_THREAD_ID="22", GITHUB_REPOSITORY="RsNest/mtevil")
        with patch.dict(bot.os.environ, env), patch.object(bot, "github_api", api), \
                patch.object(bot, "send_payload", send), \
                patch.object(bot, "pin_telegram_message", return_value=(True, "")) as pin:
            self.assertEqual(bot.announce_all("v0.7.0"), 1)
            self.assertIn("@mtevil_chat/22", release["body"])
            self.assertNotIn("/General", release["body"])
            self.assertEqual(bot.announce_all("v0.7.0"), 0)
            self.assertEqual(bot.announce_all("v0.7.0"), 0)
            self.assertEqual(len(calls), 3)
            self.assertEqual(calls[0]["message_thread_id"], 22)
            for payload in calls[1:]:
                self.assertNotIn("message_thread_id", payload)
                self.assertEqual(payload["text"], calls[0]["text"])
            pin.assert_called_once()

    def test_preview_stays_in_release_topic(self):
        from unittest.mock import patch
        with patch.object(bot, "main", return_value=0) as send:
            bot.announce_all("v0.6.1-rc.1")
            send.assert_called_once_with("v0.6.1-rc.1")
