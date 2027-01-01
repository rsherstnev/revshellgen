# revshellgen

Консольный генератор reverse shell, bind shell, нагрузок MSFVenom, HoaxShell и готовых шеллкодов. Аналог [revshells.com](https://revshells.com/) для терминала с фильтрами по ОС и интерпретатору, выбором слушателя, кодированием и автокомплитом для ZSH.

База содержит **162 нагрузки**: 135 из [0dayCTF/reverse-shell-generator](https://github.com/0dayCTF/reverse-shell-generator) и 27 дополнительных вариантов из исходной версии этого скрипта.

## Возможности

- категории `reverse`, `bind`, `msfvenom`, `hoaxshell` и `assembled`;
- фильтрация по ОС: Linux, Windows и macOS;
- фильтрация по интерпретатору и поиск по названию;
- выбор конкретной нагрузки по имени или номеру;
- подстановка адреса, порта, оболочки и версии Python;
- кодирование URL, double URL и Base64;
- команды слушателей Netcat, Ncat, Socat, Metasploit, HoaxShell и других;
- табличный список нагрузок;
- вывод в виде готовой команды или JSON;
- сохранение в файл и копирование в буфер обмена;
- раздача нагрузки по HTTP;
- интерактивный режим и автокомплит для ZSH;
- поддержка синтаксиса исходного скрипта.

## Требования и установка

Нужен Python 3. Сторонние Python-зависимости не используются.

```bash
git clone https://github.com/rsherstnev/revshellgen.git
cd revshellgen
chmod +x revshellgen.py
```

Файл `payloads.json` должен находиться рядом с `revshellgen.py`.

Проверка запуска:

```bash
./revshellgen.py --help
```

Также поддерживается запуск через интерпретатор:

```bash
python3 revshellgen.py --help
```

### Установка через uv

Установите [uv](https://docs.astral.sh/uv/), если он ещё не установлен:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Клонируйте репозиторий, перейдите в его каталог и установите команду:

```bash
git clone https://github.com/rsherstnev/revshellgen.git
cd revshellgen
uv tool install .
```

Uv создаст изолированное окружение, установит туда генератор вместе с `payloads.json` и добавит команду `revshellgen`. Сторонние зависимости проекта отсутствуют.

Проверка и пример использования:

```bash
revshellgen --help
revshellgen -l 10.10.14.5 -p 4444 -n "Bash -i" --shell bash --raw
```

Удаление установленной команды:

```bash
uv tool uninstall revshellgen
```

## Быстрый старт

Сгенерировать Bash reverse shell и команду слушателя:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 -n "Bash -i" --shell bash
```

В выводе будут команда для запуска слушателя и готовая нагрузка с подставленными адресом и портом.

Получить все Bash-нагрузки для Linux:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 -t bash --os linux
```

Получить только сырую нагрузку без заголовков и слушателя:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 -n "Bash -i" --shell bash --raw
```

## Основные параметры

| Параметр | Назначение |
|---|---|
| `-l`, `--lhost`, `--ip`, `--host` | Адрес атакующей машины (`LHOST`). |
| `-p`, `--lport`, `--port` | Порт прослушивания (`LPORT`), от 1 до 65535. |
| `-t`, `--type` | Категория, интерпретатор или строка поиска. |
| `-c`, `--category` | Явный выбор категории: `reverse`, `bind`, `msfvenom`, `hoaxshell`, `assembled`, `all`. |
| `--os` | Фильтр ОС: `all`, `linux`, `windows`, `mac`. |
| `-i`, `--interpreter` | Фильтр интерпретатора: `bash`, `python`, `php`, `perl`, `nc`, `powershell` и другие. |
| `-n`, `--name` | Точное название, подстрока названия или номер из `--list`. Можно повторять. |
| `--search` | Поиск подстроки в названии нагрузки. |
| `--shell` | Оболочка для подстановки в `{shell}`; по умолчанию `sh`. |
| `--python-version` | Версия бинарного файла Python, например `3` или `2.7`. |
| `-e`, `--encoding` | Кодирование: `none`, `url`, `double-url`, `base64`. |
| `--listener` | Слушатель по имени или номеру; `all` выводит все варианты. |
| `--no-listener` | Не выводить команду слушателя. |
| `--first` | Оставить только первую подходящую нагрузку. |
| `-I`, `--interactive` | Запустить интерактивный режим. |
| `--no-color` | Отключить ANSI-цвета. |

Если категория не указана, используется `reverse`. При выборе через `-n/--name` без явной категории поиск выполняется по всем категориям.

## Просмотр доступных значений

Таблица всех нагрузок:

```bash
./revshellgen.py --list
```

Фильтрация таблицы:

```bash
./revshellgen.py --list --category reverse --os linux --interpreter bash
./revshellgen.py --list --category all --search python
./revshellgen.py --list --category msfvenom --os windows
```

Списки оболочек и слушателей:

```bash
./revshellgen.py --list-shells
./revshellgen.py --list-listeners
./revshellgen.py --list-listeners -p 5555
```

Номер из первой колонки таблицы можно передать в `-n` вместе с теми же фильтрами:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 --category reverse --os linux --interpreter bash -n 1
```

## Примеры генерации

Python reverse shell с Base64-кодированием:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 \
  -t python --shell /bin/bash --python-version 3 -e base64
```

PowerShell-нагрузка и слушатель Ncat:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 \
  -n "PowerShell #1" --os windows --listener ncat
```

MSFVenom для Windows:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 \
  --category msfvenom --os windows -n meterpreter
```

Готовый шеллкод:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 \
  --category assembled --os windows -n "Windows - Reverse TCP (x64)"
```

Несколько нагрузок по имени:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 \
  -n "Bash -i" -n "Python3 #1" --shell bash
```

По умолчанию используется слушатель `nc`; для MSFVenom — `msfconsole`, для HoaxShell — `hoaxshell`. Для портов ниже 1024 к команде слушателя автоматически добавляется `sudo`.

## Сохранение и вывод результата

Только первая подходящая нагрузка:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 -t python --first --raw
```

Сохранить чистую команду в файл:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 \
  -n "Bash -i" --shell bash --raw -o shell.sh
```

Получить JSON с названиями, категориями, ОС, интерпретаторами и командами:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 -t bash --json
```

Скопировать нагрузку в буфер обмена:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 -n "Bash -i" --copy
```

Для копирования используется доступный системный инструмент: `wl-copy`, `xclip`, `xsel`, `pbcopy` или `clip`.

## Раздача по HTTP

Запустить HTTP-сервер с сырой нагрузкой на порту 8000:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 \
  -n "Bash -i" --shell bash --serve 8000
```

Получить нагрузку:

```bash
curl http://127.0.0.1:8000/
```

Если порт после `--serve` не указан, также используется 8000. По умолчанию сервер привязывается к `0.0.0.0`; адрес можно изменить:

```bash
./revshellgen.py -l 10.10.14.5 -p 4444 \
  -n "Bash -i" --serve 8000 --serve-host 127.0.0.1
```

Остановка сервера — `Ctrl+C`.

## Интерактивный режим

```bash
./revshellgen.py --interactive
```

Вызов без аргументов в терминале также открывает интерактивный режим. Можно заранее задать значения адреса и порта:

```bash
./revshellgen.py -I -l 10.10.14.5 -p 4444
```

В интерактивном режиме доступны выбор ОС, категории, интерпретатора, оболочки, кодирования, слушателя и нагрузки. Команда `+` после генерации увеличивает порт на единицу.

## Автокомплит для ZSH

Файл `_revshellgen` дополняет флаги, категории, ОС, интерпретаторы, кодирования, файлы, оболочки, слушатели и названия нагрузок. Данные для динамической подстановки читаются из `payloads.json`.

Установка для текущего пользователя:

```bash
mkdir -p ~/.zsh/completions
cp _revshellgen ~/.zsh/completions/
```

Добавьте в `~/.zshrc` **перед** инициализацией `compinit`:

```zsh
fpath=(~/.zsh/completions $fpath)
autoload -Uz compinit && compinit
```

Перезапустите ZSH:

```bash
exec zsh
```

## Совместимость с исходным скриптом

Старый позиционный формат сохранён:

```bash
./revshellgen.py <LHOST> <LPORT> <TYPE> [PYTHON_VERSION]
```

Например:

```bash
./revshellgen.py 10.10.14.5 4444 python 3
```

Доступные старые типы: `netcat`, `bash`, `file`, `python`, `awk`, `lua`, `php`, `perl`, `ruby`, `socat`, `openssl`, `powershell`.

## Структура проекта

| Файл | Назначение |
|---|---|
| `revshellgen.py` | Генератор и интерфейс командной строки. |
| `pyproject.toml` | Сборка пакета и установка команды `revshellgen` через uv. |
| `payloads.json` | Нагрузки, оболочки, слушатели и шаблоны совместимости. |
| `_revshellgen` | Автокомплит для ZSH. |
| `LICENSE` | Лицензия MIT и атрибуция исходного проекта. |

При добавлении записей в `payloads.json` они автоматически появляются в генераторе и ZSH-автокомплите.

## Лицензия и источник

Проект распространяется по лицензии MIT. База нагрузок и часть логики основаны на [0dayCTF/reverse-shell-generator](https://github.com/0dayCTF/reverse-shell-generator), Copyright (c) 2022 Ryan Montgomery. Подробности в `LICENSE`.
