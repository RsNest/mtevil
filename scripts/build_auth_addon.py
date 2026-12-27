#!/usr/bin/env python3
"""Build a reproducible offline panel add-on, without editing the v0.8.0 assets."""
import argparse
import hashlib
import io
from pathlib import Path
import runpy
import stat
import tempfile
import zipfile


HERE = Path(__file__).resolve().parent
DEPLOY = HERE.parent / "deploy"
README = """# Вход в панель mtevil v0.8.0

Дополнение добавляет учётные записи, роли и одноразовые коды приложения
аутентификации. Требуются Linux, Python 3.11 или новее и исходная установка
mtevil v0.8.0. Существующие настройки, данные и контейнер прокси сохраняются.
Для настройки самого публичного HTTPS понадобится доступ к сети.

## Установка

1. Сверьте SHA-256 скачанного ZIP с опубликованной суммой дополнения.
   Хеши внутри комплекта не заменяют эту проверку.
2. Распакуйте ZIP в отдельный закрытый каталог и перейдите в него. Никогда
   не распаковывайте поверх работающей установки. Выполняйте команды
   от имени её владельца. Закройте запущенную панель перед заменой файлов.
3. Проверьте владельца и права доступа. Если ваш личный каталог установки
   допускает запись для группы, закройте её командой `chmod go-w "$HOME/mtevil"`
   без рекурсии. Подставьте свой каталог, если он отличается от примера.

```sh
python3 -I apply.py --dir "$HOME/mtevil"
```

Если HTTPS ещё не настроен, выполните `mtevilctl panel setup` и следуйте
подсказкам. Чтобы включить второй фактор, выполните `mtevilctl panel auth`
в терминале на сервере. Добавьте показанный ключ в приложение для кодов TOTP.
Не пересылайте ключ другим людям. После подтверждения дождитесь следующего
кода и запустите панель командой `mtevilctl panel serve`. Для доступа через SSH
используйте `mtevilctl panel ssh`.

Установщик проверяет файлы по SHA-256. Меняются только `setup.py`, `panel.pyz`
и `mtevilctl`. Каталоги и файлы должны принадлежать вам и быть защищены
от записи другими пользователями. Исходные три файла сохраняются рядом
в `.auth-backup-v0.8.0.zip`. Сохраните этот архив и комплект дополнения.
Архив не содержит настроек или базы аккаунтов.

Не запускайте старый `install.sh` поверх установки с дополнением. Он заменит
инструменты исходными файлами v0.8.0 без проверки настроек 2FA. Если это
произошло, остановите службу панели, повторите `apply.py` и только затем
открывайте публичную панель командой `mtevilctl panel serve`.

В правом верхнем углу панели нажмите свой логин. В «Мой профиль» можно
сменить логин и пароль. Для нового участника выберите «Добавить аккаунт»,
назначьте роль и передайте данные лично. Участник открывает HTTPS-адрес,
вводит логин и пароль, нажимает «Настроить 2FA», добавляет QR в приложение
и вводит шесть цифр. Код подтверждения используется только один раз.
В списке аккаунтов доступны смена роли, выход со всех устройств, сброс
второго фактора, блокировка и удаление. Для подтверждения введите свой пароль.
Управление аккаунтами панели не меняет ключи для подключения к Telegram.

## Восстановление и удаление

Если операцию прервали, проверьте свободное место и повторите ту же команду.
Повторная установка безопасна. Если у панели есть учётные записи и включён
HTTPS, перед удалением выполните `mtevilctl panel disable`. Это исключит
возврат к публичному входу без второго фактора.

```sh
python3 -I apply.py --dir "$HOME/mtevil" --remove
```

После удаления будут восстановлены исходные файлы версии v0.8.0. Настройки
и база учётных записей останутся на диске. В исходной версии панели второй
фактор не поддерживается. Не включайте на ней публичный доступ, если вам
нужна двухфакторная аутентификация.
"""


def payload():
    ctl = DEPLOY / "mtevilctl"
    if ctl.is_symlink() or not ctl.is_file():
        raise ValueError("missing or linked mtevilctl")
    with tempfile.TemporaryDirectory() as tmp:
        destination = Path(tmp)
        runpy.run_path(str(DEPLOY / "build_panel.py"))["build"](DEPLOY, destination)
        with zipfile.ZipFile(destination / "panel.pyz") as bundle:
            if "panel_auth.py" not in bundle.namelist():
                raise ValueError("missing authentication module in panel.pyz")
        return {"setup.py": (destination / "setup.py").read_bytes(),
                "panel.pyz": (destination / "panel.pyz").read_bytes(),
                "mtevilctl": ctl.read_bytes()}


def build(output):
    files = payload()
    sums = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())}
    template = (HERE / "apply_auth_addon.py").read_bytes()
    marker = b"\nADDON = {}\n"
    if template.count(marker) != 1:
        raise ValueError("missing or ambiguous add-on digest marker")
    files["apply.py"] = template.replace(marker, f"\nADDON = {sums!r}\n".encode())
    compile(files["apply.py"], "apply.py", "exec")
    files["README.md"] = README.encode()
    content = io.BytesIO()
    with zipfile.ZipFile(content, "w") as archive:
        for name, data in sorted(files.items()):
            item = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            item.create_system = 3
            mode = 0o755 if name in ("setup.py", "mtevilctl", "apply.py") else 0o644
            item.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(item, data)
    data = content.getvalue()
    with output.open("xb") as stream:
        stream.write(data)
    return hashlib.sha256(data).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New .zip file")
    path = parser.parse_args().output
    print(f"{build(path)}  {path.name}")
