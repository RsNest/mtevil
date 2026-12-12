import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


RELEASE_TAG = re.compile(
    r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?"
)
NOTES_DIR = Path(__file__).resolve().parents[1] / "docs" / "releases"
TELEGRAM_MAX_LEN = 3800


def github_api(endpoint, payload=None):
    command = ["gh", "api", endpoint]
    if payload is not None:
        command.extend(["--method", "PATCH", "--input", "-"])
    result = subprocess.run(
        command,
        input=json.dumps(payload) if payload is not None else None,
        encoding="utf-8",
        check=True,
        stdout=subprocess.PIPE,
    )
    return json.loads(result.stdout)


def md_inline_to_html(text):
    """Convert basic Markdown inline spans (**bold**, `code`, [label](url)) to Telegram HTML."""
    code_spans = []

    def stash_code(m):
        idx = len(code_spans)
        code_spans.append(f"<code>{html.escape(m.group(1))}</code>")
        return f"\x00CODE{idx}\x00"

    masked = re.sub(r"`([^`]+)`", stash_code, text)
    escaped = html.escape(masked)
    escaped = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r'<a href="\2">\1</a>', escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", escaped)
    for idx, code_html in enumerate(code_spans):
        escaped = escaped.replace(f"\x00CODE{idx}\x00", code_html)
    return escaped


def release_highlights(notes):
    """Prefer a curated summary, otherwise use one sentence per change."""
    curated, changes = [], []
    section = ""
    fence = None
    first_paragraph = True
    for raw in re.sub(r"<!--.*?-->", "", notes, flags=re.S).splitlines():
        line = raw.strip()
        if line.startswith(("```", "~~~")):
            if fence is None:
                fence = line[:3]
            elif line.startswith(fence):
                fence = None
            continue
        if fence or not line:
            continue
        heading = re.match(r"^#{1,6}\s+(.+)$", line)
        if heading:
            section = heading[1].strip().casefold().rstrip(":")
            first_paragraph = True
            continue
        if section.startswith(("как проверить", "как обновить", "порядок обновления",
                               "откат", "известные ограничения", "проверка", "new contributors")):
            continue
        if line.startswith(("|", ">", "#")) or raw.startswith("    "):
            continue
        bullet = re.match(r"^[-*•]\s+(.+)$", line)
        if not bullet and not first_paragraph:
            continue
        first_paragraph = False
        item = bullet[1] if bullet else line
        item = re.split(r"\s+by @\S+\s+in https?://", item, maxsplit=1)[0].strip()
        if not item or item.lstrip("*").lower().startswith(("full changelog", "@", "http")):
            continue
        if section == "коротко":
            curated.append(item)
        else:
            changes.append(re.split(r"(?<=[.!?])\s+", item, maxsplit=1)[0])
    return list(dict.fromkeys(curated or changes))[:5]


def build_message(tag, release):
    notes_file = NOTES_DIR / f"{tag}.md"
    notes = notes_file.read_text(encoding="utf-8") if notes_file.is_file() else (release.get("body") or "")
    is_rc = "-rc." in tag
    badge = "🧪" if is_rc else "🚀"
    rc_label = " <i>(предварительный релиз)</i>" if is_rc else ""
    header = f"{badge} <b>mtevil {html.escape(tag)}</b>{rc_label}"

    update_cmd = "mtevilctl update --prerelease" if is_rc else "mtevilctl update"
    footer = (
        "<b>Как обновиться:</b>\n"
        f"<code>{update_cmd}</code>"
    )

    bullets = []
    for item in release_highlights(notes):
        if len(item) > 200:
            item = item[:199].rsplit(" ", 1)[0] + "…"
        line = "• " + md_inline_to_html(item)
        if len(header) + len(footer) + len("\n".join(bullets + [line])) + 4 <= TELEGRAM_MAX_LEN:
            bullets.append(line)
    if not bullets:
        raise ValueError("Нет описания изменений. Добавьте список под заголовком «## Коротко».")
    return "\n\n".join([header, "\n".join(bullets), footer])


def send_telegram(token, chat, thread_id, text, release_url):
    payload = {
        "chat_id": chat,
        "message_thread_id": thread_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
        "reply_markup": {
            "inline_keyboard": [
                [
                    {"text": "📦 Релиз на GitHub", "url": release_url},
                    {"text": "📖 Документация", "url": "https://github.com/RsNest/mtevil#readme"},
                ]
            ]
        },
    }
    request = Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=20) as response:
            result = json.load(response)
    except HTTPError as error:
        delivery = "rejected" if 400 <= error.code < 500 else "unknown"
        return delivery, f"Telegram HTTP {error.code}"
    except (URLError, OSError, ValueError):
        return "unknown", "Telegram transport or response error"
    if isinstance(result, dict) and result.get("ok") is True:
        return "sent", str(result["result"]["message_id"])
    if isinstance(result, dict) and result.get("ok") is False:
        return "rejected", f"Telegram API {result.get('error_code', 'error')}"
    return "unknown", "Unexpected Telegram response"


def pin_telegram_message(token, chat, message_id):
    """Pin an announced release message silently in the Telegram chat."""
    payload = {
        "chat_id": chat,
        "message_id": int(message_id),
        "disable_notification": True,
    }
    request = Request(
        f"https://api.telegram.org/bot{token}/pinChatMessage",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=20) as response:
            result = json.load(response)
    except HTTPError as error:
        return False, f"Telegram HTTP {error.code}"
    except (URLError, OSError, ValueError):
        return False, "Telegram transport or response error"
    if isinstance(result, dict) and result.get("ok") is True:
        return True, "pinned"
    if isinstance(result, dict) and result.get("ok") is False:
        return False, f"Telegram API {result.get('error_code', 'error')}"
    return False, "Unexpected Telegram response"


def main(tag):
    if not RELEASE_TAG.fullmatch(tag):
        print("Telegram announcements cover SemVer release and pre-release tags only.")
        return 0
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        print("::warning::TELEGRAM_BOT_TOKEN is missing. Release announcement was skipped.")
        return 0
    chat = os.environ.get("TELEGRAM_CHAT_ID", "@mtevil_chat")
    topic = os.environ.get("TELEGRAM_MESSAGE_THREAD_ID", "")
    if not re.fullmatch(r"@[A-Za-z0-9_]+|-\d+", chat) or not topic.isascii() or not topic.isdecimal() or int(topic) <= 1:
        print("::error::Set TELEGRAM_CHAT_ID and TELEGRAM_MESSAGE_THREAD_ID to a forum group and its release topic.")
        return 1
    thread_id = int(topic)
    marker = f"<!-- mtevil-telegram-announced {chat}/{thread_id} -->"
    releases = f"repos/{os.environ['GITHUB_REPOSITORY']}/releases"
    release = github_api(f"{releases}/tags/{tag}")
    if release.get("draft"):
        print("::error::Publish the GitHub release before announcing it.")
        return 1
    body = release.get("body") or ""
    if marker in body:
        print(f"Skipping {tag}: announcement already attempted in this Telegram topic.")
        return 0

    try:
        text = build_message(tag, release)
    except ValueError as error:
        print(f"::error::{error}")
        return 1
    release_endpoint = f"{releases}/{release['id']}"
    github_api(release_endpoint, {"body": body + "\n\n" + marker + "\n"})
    delivery, detail = send_telegram(token, chat, thread_id, text, release["html_url"])
    if delivery == "sent":
        print(f"Announced {tag} in Telegram topic {thread_id} (message {detail}).")
        if "-" not in tag:
            pinned, pin_detail = pin_telegram_message(token, chat, detail)
            if pinned:
                print(f"Pinned release message {detail} in {chat}.")
            else:
                print(f"::warning::Failed to pin release message {detail}: {pin_detail}. Check bot pin permissions.")
        return 0
    if delivery == "rejected":
        github_api(release_endpoint, {"body": body})
        print(f"::error::{detail}. Check the bot and channel permissions before retrying.")
    else:
        print(f"::error::{detail}. Check the channel before removing the announcement marker and retrying.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
