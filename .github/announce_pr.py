"""One Telegram General announcement per public PR opening. Never run PR code."""
import html
import json
import os
from pathlib import Path
import re
import textwrap
import unicodedata

from announce_release import send_payload


def clean(text, width):
    # Treat author text as data. Drop links, mentions, control and bidi characters.
    text = unicodedata.normalize("NFKC", text[:1000])
    text = "".join(c if c.isprintable() else " " for c in text)
    text = re.sub(r"!?\[([^]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]*>|[*`]", "", text)
    text = " ".join(word for word in text.split()
                    if not re.search(r"@|://|\.[^\W\d_]{2,}\b", word))
    if len(text) > width:
        text = re.split(r"(?<=[.!?])\s+", text, maxsplit=1)[0]
    return html.escape(textwrap.shorten(text, width, placeholder="…"))


def changes(body):
    body = body[:12000]
    body = re.sub(r"<!--.*?-->|\x60{3}.*?\x60{3}", "", body, flags=re.S)
    blocks = re.split(r"(?m)^#{1,4}\s+(.+)$", body)
    for title, section in [*zip(blocks[1::2], blocks[2::2]), ("", blocks[0])]:
        if title and title.strip().casefold().rstrip(":") not in {
            "что изменилось", "ключевые изменения", "кратко", "summary", "changes", "what changed"
        }:
            continue
        bullets = []
        for line in section.splitlines():
            match = re.match(r"^\s*(?:[-*+] |\d+[.)] )(.+)", line)
            if match and not re.match(r"\[[ xX]\]", match[1].lstrip()):
                item = clean(match[1], 180)
                if item and item not in bullets:
                    bullets.append(item)
                    if len(bullets) == 3:
                        break
        if bullets:
            return bullets
        # Some authors use a short paragraph instead of a list.
        for line in section.splitlines():
            if line.strip() and not line.lstrip().startswith(("[", "-", "*", ">", "|", "~~~")):
                summary = clean(line, 180)
                if summary:
                    return [summary]
    return []


def payload(event, chat):
    pr = event["pull_request"]
    number = int(event["number"])
    title = clean(pr["title"], 145) or "Изменения в mtevil"
    author = html.escape(pr["user"]["login"])
    status = "Черновик PR" if pr["draft"] else "Новый PR"
    lines = [f"🔀 <b>{status} #{number}</b> · GitHub <code>{author}</code>", title]
    items = changes(pr.get("body") or "")
    if items:
        lines.extend(["", "<b>По описанию автора</b>", *("• " + item for item in items)])
    lines.extend(["", "Изменения ещё не приняты."])
    # General is selected by omitting message_thread_id.
    return {
        "chat_id": chat,
        "text": "\n".join(lines),
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
        "reply_markup": {"inline_keyboard": [[{
            "text": "Посмотреть PR на GitHub",
            "url": f"https://github.com/RsNest/mtevil/pull/{number}",
        }]]},
    }


def main():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        raise SystemExit("Missing TELEGRAM_BOT_TOKEN")
    result, detail = send_payload(token, payload(event, os.environ["TELEGRAM_CHAT_ID"]))
    if result != "sent":
        raise SystemExit(f"Telegram delivery {result}: {detail}")
    print(f"Announced PR #{int(event['number'])} in General (message {detail}).")


if __name__ == "__main__":
    main()
