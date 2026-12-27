import html
import json
import os
from pathlib import Path
import re
import secrets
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


class EmptyAnnouncement(ValueError):
    """No user-visible change would appear in the Telegram message."""


def build_message(tag, release):
    notes_file = NOTES_DIR / f"{tag}.md"
    notes = notes_file.read_text(encoding="utf-8") if notes_file.is_file() else (release.get("body") or "")
    preview = "-" in tag
    badge = "🧪" if preview else "🚀"
    label = " <i>(предварительная версия)</i>" if preview else ""
    header = f"{badge} <b>mtevil {html.escape(tag)}</b>{label}"

    # Prefer a short, hand-written summary. Older notes use prose or lists.
    notes = re.sub(r"<!--.*?-->", "", notes, flags=re.S)
    notes = re.sub(r"!\[[^\]\n]*\]\([^)\n]+\)", "", notes)
    notes = re.sub(r"(?ms)^\s*(```|~~~).*?^\s*\1[^\n]*", "", notes)
    sections = re.split(r"(?m)^#{2,3}[ \t]+(.+)$", notes)
    pairs = [("", sections[0]), *zip(sections[1::2], sections[2::2])]
    summary = [pair for pair in pairs if pair[0].strip().casefold() == "коротко" and pair[1].strip()]
    blocks = []
    for title, body in summary or pairs:
        title = title.strip()
        if re.match(r"^(обновление|как обновиться|как проверить|установка|установка и обновление|"
                    r"проверка|проверки|откат|известные ограничения|новые участники|"
                    r"new contributors|upgrade|installation)[: ]*$", title, re.I):
            continue
        lines = []
        for paragraph in re.split(r"\n\s*\n|\n(?=\s*[-*+]\s)", body.strip()):
            raw = [line.strip() for line in paragraph.splitlines()
                   if not line.lstrip().startswith(("#", "|", "Full Changelog", "**Full Changelog"))]
            text = re.sub(r"^(?:[-*+>]\s+|\d+\.\s+)", "", " ".join(raw).strip())
            text = re.split(r"\s+by @\S+\s+in https?://", text, maxsplit=1)[0].strip()
            if not summary or len(text) > 400:
                text = re.split(r"(?<=[.!?])\s+", text, maxsplit=1)[0]
            if len(text) > 400:
                text = text[:395].rsplit(" ", 1)[0] + "…"
            visible = re.sub(r"\[([^\]]*)\]\(https?://[^)]+\)", r"\1", text)
            visible = visible.strip(" *`_").casefold()
            if (not any(char.isalnum() for char in visible)
                    or visible.startswith(("@", "http://", "https://", "full changelog"))
                    or visible in {"mtevilctl update", "mtevilctl update --prerelease"}):
                continue
            lines.append("• " + md_inline_to_html(text))
        if lines:
            heading = f"<b>{html.escape(title)}</b>\n" if title and not summary else ""
            blocks.append(heading + "\n".join(lines[:4 if summary else 2]))

    update_cmd = "mtevilctl update --prerelease" if preview else "mtevilctl update"
    footer = (
        "<b>Как обновиться</b>\n"
        f"<code>{update_cmd}</code>"
    )

    parts = [header]
    intro_file = NOTES_DIR / f"{tag}.telegram.txt"
    if intro_file.is_file():
        intro = html.escape(intro_file.read_text(encoding="utf-8").strip())
        if intro and len("\n\n".join([header, intro, footer])) <= TELEGRAM_MAX_LEN:
            parts.append(intro)
    before_changes = len(parts)
    for block in blocks:
        if len("\n\n".join([*parts, block, footer])) <= TELEGRAM_MAX_LEN:
            parts.append(block)
    if len(parts) == before_changes:
        raise EmptyAnnouncement("Нет изменений для анонса. Добавьте короткий пункт в раздел «Коротко».")
    return "\n\n".join([*parts, footer])


def telegram_payload(chat, thread_id, text, release_url):
    return {
        "chat_id": chat,
        **({"message_thread_id": thread_id} if thread_id is not None else {}),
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



def send_telegram(token, chat, thread_id, text, release_url):
    return send_payload(token, telegram_payload(chat, thread_id, text, release_url))


def telegram_error(error, token):
    # Telegram returns the same HTTP status for several unrelated failures.
    status = f"Telegram HTTP {error.code}"
    try:
        data = json.loads(error.read(4096))
    except (OSError, ValueError):
        return status
    description = data.get("description") if isinstance(data, dict) else None
    if not isinstance(description, str):
        return status
    detail = " ".join(description.replace(token, "[redacted]").split())[:160]
    return f"{status} ({detail})"


def photo_request(token, payload, photo):
    """Upload a release cover directly so Telegram needs no external image fetch."""
    fields = dict(payload)
    fields["caption"] = fields.pop("text")
    fields.pop("disable_web_page_preview", None)
    boundary = secrets.token_hex(24)
    parts = []
    for key, value in fields.items():
        value = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        parts.append((f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n'
                      f'{value}\r\n').encode())
    parts.append((f'--{boundary}\r\nContent-Disposition: form-data; name="photo"; '
                  'filename="release.jpg"\r\nContent-Type: image/jpeg\r\n\r\n').encode())
    parts.extend([photo, f"\r\n--{boundary}--\r\n".encode()])
    return Request(f"https://api.telegram.org/bot{token}/sendPhoto", data=b"".join(parts),
                   headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}, method="POST")


def send_payload(token, payload, *, receipt=None, photo=None):
    request = photo_request(token, payload, photo) if photo is not None else Request(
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
        return delivery, telegram_error(error, token)
    except (URLError, OSError, ValueError):
        return "unknown", "Telegram transport or response error"
    if isinstance(result, dict) and result.get("ok") is True:
        message = result.get("result")
        if isinstance(message, dict) and type(message.get("message_id")) is int:
            if receipt is not None:
                receipt.update(message)
            return "sent", str(message["message_id"])
        return "unknown", "Missing Telegram message ID"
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
        return False, telegram_error(error, token)
    except (URLError, OSError, ValueError):
        return False, "Telegram transport or response error"
    if isinstance(result, dict) and result.get("ok") is True:
        return True, "pinned"
    if isinstance(result, dict) and result.get("ok") is False:
        return False, f"Telegram API {result.get('error_code', 'error')}"
    return False, "Unexpected Telegram response"


def announce_all(tag):
    status = main(tag)
    if "-" not in tag:
        # Reload release metadata so each destination keeps its own delivery marker.
        general_status = main(tag, general=True)
        return status or general_status
    return status


def main(tag, *, general=False):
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
    thread_id = None if general else int(topic)
    destination = "General" if general else str(thread_id)
    marker = f"<!-- mtevil-telegram-announced {chat}/{destination} -->"
    releases = f"repos/{os.environ['GITHUB_REPOSITORY']}/releases"
    release = github_api(f"{releases}/tags/{tag}")
    if release.get("draft"):
        print("::error::Publish the GitHub release before announcing it.")
        return 1
    body = release.get("body") or ""
    if marker in body:
        print(f"Skipping {tag}: announcement already attempted in Telegram topic {destination}.")
        return 0

    try:
        text = build_message(tag, release)
    except EmptyAnnouncement as exc:
        print(f"::error::{exc}")
        return 1
    cover = NOTES_DIR / f"{tag}.jpg"
    photo = cover.read_bytes() if cover.is_file() else None
    if photo is not None and (not photo.startswith(b"\xff\xd8") or len(photo) > 10_000_000
                              or len(text.encode("utf-16-le")) > 2048):
        print("::error::Check the JPEG cover and Telegram caption length.")
        return 1
    release_endpoint = f"{releases}/{release['id']}"
    github_api(release_endpoint, {"body": body + "\n\n" + marker + "\n"})
    if photo is None:
        delivery, detail = send_telegram(token, chat, thread_id, text, release["html_url"])
    else:
        receipt = {}
        payload = telegram_payload(chat, thread_id, text, release["html_url"])
        delivery, detail = send_payload(token, payload, photo=photo, receipt=receipt)
        if delivery == "sent":
            actual = receipt.get("message_thread_id")
            matches = actual in (None, 1) if general else actual == thread_id
            if (not receipt.get("photo") or not matches
                    or tag not in receipt.get("caption", "")):
                print(f"::error::Check Telegram photo receipt for message {detail} before retrying.")
                return 1
            print(f"Verified Telegram photo, caption and topic {destination} for {tag}.")
    if delivery == "sent":
        print(f"Announced {tag} in Telegram topic {destination} (message {detail}).")
        if not general and "-" not in tag:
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
    sys.exit(announce_all(sys.argv[1]))
