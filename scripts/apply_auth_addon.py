#!/usr/bin/env python3
"""Offline installer template. build_auth_addon.py pins its three new payloads."""
import argparse
import contextlib
import fcntl
import hashlib
import io
import os
from pathlib import Path
import stat
import sys
import tempfile
import zipfile


# Published v0.8.0 SHA256SUMS. Never infer these from the target installation.
ORIGINAL = {
    "panel.pyz": "31095da7be9bedd53ed2c42d7ff6946aece835e727e3b18241f5fc9cc3b7a2f5",
    "mtevilctl": "eb133379bc7615b2733df15686f47304ec2437bf271e1fbbe1a55a8a46dcd213",
    "setup.py": "b19247a7a5a72d421d96511d065a62bf730fc85dfdf2dcb86f0b40a397a008f9",
}
ADDON = {}
BACKUP = ".auth-backup-v0.8.0.zip"
MAX_SIZE = 8 * 1024 * 1024


class InstallError(Exception):
    pass


def directory(path, private=False):
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if (path.resolve(strict=True) != path.absolute() or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or mode & 0o022 or (private and mode != 0o700)):
        raise InstallError(f"Проверьте владельца, права и отсутствие ссылок в каталоге {path.name}.")


def checked_file(stream, path):
    info = os.fstat(stream.fileno())
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
            or not os.path.samestat(info, path.lstat())):
        raise InstallError(f"Нужен обычный файл владельца без ссылок: {path.name}.")
    return stat.S_IMODE(info.st_mode)


@contextlib.contextmanager
def locked(path):
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        checked_file(stream, path)
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise InstallError("Установка занята. Завершите работу панели и повторите команду.") from None
        yield


def read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        mode = checked_file(stream, path)
        if mode & 0o7022 or (path.name == BACKUP and mode != 0o600):
            raise InstallError(f"Недопустимые права файла {path.name}.")
        data = stream.read(MAX_SIZE + 1)
        if len(data) > MAX_SIZE:
            raise InstallError(f"Слишком большой файл {path.name}.")
        return data, mode


def tools(root):
    return {name: read(root / name) for name in ORIGINAL}


def hashes(files):
    return {name: hashlib.sha256(data).hexdigest() for name, (data, _) in files.items()}


def write(path, data, mode):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def sync_folder(root):
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def backup_bytes(files):
    content = io.BytesIO()
    with zipfile.ZipFile(content, "w") as archive:
        for name, (data, mode) in files.items():
            item = zipfile.ZipInfo(name)
            item.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(item, data)
    return content.getvalue()


def unpack_original(data):
    invalid = InstallError(f"Повреждён архив восстановления {BACKUP}.")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if sorted(archive.namelist()) != sorted(ORIGINAL):
            raise invalid
        files = {}
        for entry in archive.infolist():
            mode = entry.external_attr >> 16
            if (not stat.S_ISREG(mode) or mode & 0o7022 or entry.file_size > MAX_SIZE
                    or entry.compress_type != zipfile.ZIP_STORED or entry.flag_bits & 1):
                raise invalid
            files[entry.filename] = archive.read(entry), stat.S_IMODE(mode)
    if hashes(files) != ORIGINAL:
        raise invalid
    return files


def validate_tool_modes(files):
    for name, (_, mode) in files.items():
        required = 0o400 if name == "panel.pyz" else 0o500
        if mode & required != required or (name == "panel.pyz" and mode & 0o111):
            raise InstallError(f"Проверьте права установленного файла {name}.")


def publish(root, staging, current, desired):
    # Allocate both copies before the first rename. Even ENOSPC during staging
    # leaves the three live inodes untouched. Keep setup.py (the pin) last.
    changed = [name for name in ORIGINAL if current[name] != desired[name]]
    for name in changed:
        for prefix, version in (("before-", current), ("after-", desired)):
            path = staging / (prefix + name)
            write(path, *version[name])
            if read(path) != version[name]:
                raise InstallError("Не удалось проверить подготовленные файлы.")
    if tools(root) != current:
        raise InstallError("Установка изменилась во время подготовки.")
    try:
        for name in changed:
            os.replace(staging / ("after-" + name), root / name)
        sync_folder(root)
        if tools(root) != desired:
            raise InstallError("Файлы после замены не совпали с комплектом.")
    except BaseException:
        try:
            for name in reversed(changed):
                if not (staging / ("after-" + name)).exists():
                    os.replace(staging / ("before-" + name), root / name)
            sync_folder(root)
            if tools(root) != current:
                raise InstallError("Не удалось полностью отменить замену.")
        except (OSError, InstallError):
            raise InstallError(f"Проверьте диск и повторите команду. Сохранён архив {BACKUP}.") from None
        raise


def apply(root, source, remove=False):
    def present(path):
        try:
            os.lstat(path)
        except FileNotFoundError:
            return False
        return True

    if set(ADDON) != set(ORIGINAL):
        raise InstallError("Запускайте apply.py из проверенного комплекта дополнения.")
    directory(root)
    directory(source)
    if source.samefile(root):
        raise InstallError("Распакуйте дополнение в отдельный каталог.")

    def installed():
        files = tools(root)
        validate_tool_modes(files)
        if any(value not in (ORIGINAL[name], ADDON[name]) for name, value in hashes(files).items()):
            raise InstallError("Поддерживается только исходная v0.8.0 или это дополнение.")
        return files

    traffic = root / ".traffic.lock"
    pending = root / ".update-pending"
    # Do not create a new lock in an unrelated directory. Any interrupted
    # handoff must be diagnosed under the real lock, before inspecting tools.
    if not present(traffic) and not present(pending):
        installed()
    panel = root / ".panel-https"
    with locked(traffic):
        if present(pending):
            raise InstallError("Прервано обновление mtevil. Выполните mtevilctl status для восстановления, "
                               "проверьте версию и повторите команду.")
        payload = tools(source)
        if hashes(payload) != ADDON:
            raise InstallError("Контрольные суммы дополнения не совпали.")
        current = installed()
        panel.mkdir(mode=0o700, exist_ok=True)
        directory(panel, private=True)
        with locked(panel / "lock"):
            baseline = hashes(current) == ORIGINAL
            if remove and baseline:
                return False
            required = any(present(panel / name) for name in ("accounts.json", "auth.required"))
            if remove and required and present(panel / "access.json"):
                raise InstallError("Сначала отключите HTTPS командой mtevilctl panel disable.")
            archive = root / BACKUP
            with tempfile.TemporaryDirectory(dir=root, prefix=".auth-stage-") as tmp:
                staging = Path(tmp)
                if not present(archive):
                    if not baseline:
                        raise InstallError(f"Не найден исходный архив восстановления {BACKUP}.")
                    candidate = staging / BACKUP
                    write(candidate, backup_bytes(current), 0o600)
                    if unpack_original(read(candidate)[0]) != current:
                        raise InstallError("Не удалось проверить архив восстановления.")
                    os.replace(candidate, archive)
                    sync_folder(root)
                original = unpack_original(read(archive)[0])
                validate_tool_modes(original)
                desired = original if remove else {
                    name: (payload[name][0], current[name][1]) for name in ORIGINAL
                }
                if current == desired:
                    return False
                publish(root, staging, current, desired)
                return True


def main():
    parser = argparse.ArgumentParser(description="Дополнение для панели mtevil v0.8.0")
    parser.add_argument("--dir", type=Path, required=True, help="Каталог установленного mtevil")
    parser.add_argument("--remove", action="store_true", help="Вернуть исходные файлы панели")
    args = parser.parse_args()
    try:
        changed = apply(args.dir.expanduser().absolute(), Path(__file__).absolute().parent, args.remove)
    except InstallError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, zipfile.BadZipFile, ValueError, RuntimeError, KeyboardInterrupt):
        print("Операция прервана. Проверьте комплект, права, свободное место и повторите команду.",
              file=sys.stderr)
        return 1
    if not changed:
        print("Файлы уже в нужном состоянии.")
    elif args.remove:
        print("Исходные файлы v0.8.0 восстановлены. Настройки сохранены.")
    else:
        print("Дополнение установлено. Настройки сохранены.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
