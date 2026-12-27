"""One Telegram General announcement per public PR opening. Never run PR code."""
import html
import json
import os
from pathlib import Path
import re
import textwrap
import unicodedata

from announce_release import github_api, send_payload, telegram_error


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


def resolve_pr(event, test):
    repo = "RsNest/mtevil"
    if test:
        run_id = int(event["workflow_run"]["id"])
        title = github_api(f"repos/{repo}/actions/runs/{run_id}")["display_title"]
        if not re.fullmatch(r"Verify PR [1-9][0-9]*", title):
            raise SystemExit("Invalid test run")
        number = int(title.split()[-1])
    else:
        run = event["workflow_run"]
        linked = run["pull_requests"]
        if not linked:
            # GitHub can omit the PR association for forks.
            from urllib.parse import urlencode

            query = urlencode({"head": run["head_repository"]["owner"]["login"] + ":" + run["head_branch"],
                               "base": "main", "state": "open"})
            linked = github_api(f"repos/{repo}/pulls?{query}")
        if len(linked) != 1:
            raise SystemExit("Cannot identify a unique PR")
        number = int(linked[0]["number"])
    pr = github_api(f"repos/{repo}/pulls/{number}")
    if pr["state"] != "open" or pr["base"]["ref"] != "main" or pr["base"]["repo"]["full_name"] != repo:
        raise SystemExit("Expected an open PR targeting main")
    if not test and (pr["head"]["repo"]["id"] != run["head_repository"]["id"]
                     or pr["head"]["ref"] != run["head_branch"]):
        raise SystemExit("PR head does not match opening event")
    return {"number": number, "pull_request": pr}


def delete_test_message(token, chat, message_id):
    from urllib.error import HTTPError, URLError
    from urllib.request import Request, urlopen

    request = Request(f"https://api.telegram.org/bot{token}/deleteMessage",
                      data=json.dumps({"chat_id": chat, "message_id": message_id}).encode(),
                      headers={"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=20) as response:
            result = json.load(response)
    except HTTPError as error:
        raise SystemExit(telegram_error(error, token)) from None
    except (URLError, OSError, ValueError):
        raise SystemExit("Cannot confirm removal of test message") from None
    if result.get("ok") is not True or result.get("result") is not True:
        raise SystemExit("Telegram did not confirm removal")
    print(f"Deleted test message {message_id}")


def announce(event, token, chat, test):
    data = resolve_pr(event, test)
    # Filter by the actual PR author, including manual checks and fork PRs.
    if data["pull_request"]["user"]["id"] == 211925017:  # RsNest
        print(f"Skipping PR #{data['number']} by RsNest")
        return
    outgoing = payload(data, chat)
    if test:
        outgoing["disable_notification"] = True
    receipt = {}
    result, detail = send_payload(token, outgoing, receipt=receipt)
    if result != "sent":
        raise SystemExit(f"Telegram delivery {result}: {detail}")
    print(f"Sent PR #{data['number']} (message {detail}).", flush=True)
    if test:
        try:
            expected = html.unescape(re.sub(r"</?(?:b|code)>", "", outgoing["text"]))
            if receipt.get("text") != expected or receipt.get("message_thread_id") not in (None, 1):
                raise SystemExit("Telegram returned unexpected text or topic")
            count = len(changes(data["pull_request"].get("body") or ""))
            print(f"Verified General, exact text and {count} change summaries")
        finally:
            # The only eligible ID is the one returned by this sendMessage call.
            delete_test_message(token, chat, receipt["message_id"])


if __name__ == "__main__":
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        raise SystemExit("Missing TELEGRAM_BOT_TOKEN")
    announce(event, token, os.environ["TELEGRAM_CHAT_ID"], event["workflow_run"]["event"] == "workflow_dispatch")
