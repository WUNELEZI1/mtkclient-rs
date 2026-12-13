# MTKClient-RS

[![CI](https://github.com/WUNELEZI1/mtkclient-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/WUNELEZI1/mtkclient-rs/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-nightly-orange.svg)](rust-toolchain.toml)

> Нативный инструмент низкоуровневой прошивки и работы с устройствами на чипсетах MediaTek (MTK), написанный на Rust.
> Чистая нативная сборка, один исполняемый файл, без внешних зависимостей во время выполнения.

**Язык / Language / 语言:** [English](README.md) · [Русский](README_RU.md) · [中文](README_ZH.md)

---

## Обзор

**MTKClient-RS** — нативный инструмент на Rust для низкоуровневых операций с устройствами MediaTek. Он читает, записывает и стирает разделы, разблокирует Preloader/Bootloader, просматривает динамические разделы и извлекает Preloader — всё из одного автономного исполняемого файла. Не нужны Python, .NET, Visual C++ или libusb DLL.

Инструмент общается с устройством в режимах BROM или Preloader через USB (WinUSB). Он повторно использует сессию DA (Download Agent) между командами и поддерживает продолжение после прерывания, что сильно сокращает время чтения и записи больших разделов.

> Инструмент предназначен для владельцев устройств: обучение, исследования, ремонт и резервное копирование. См. [Предупреждение](#предупреждение-о-безопасности-и-законе).

## Возможности

- **Чтение / запись / стирание разделов** — `r` / `w` / `e` для любого раздела.
- **Работа с GPT** — `printgpt` выводит полную таблицу GPT и создаёт `scatter.txt`; `r gpt` дампит сырые данные GPT.
- **Разблокировка Bootloader** — `zyb seccfg unlock/lock` переключает загрузчик через аппаратное шифрование HACC раздела seccfg (V3/V4); `zyb oem unlock/lock` и `frp` работают с состоянием FRP/OEM.
- **AVB / vbmeta** — `zyb vbmeta` патчит vbmeta для отключения/включения проверки AVB.
- **Маршрутизация перезагрузки** — `reboot` поддерживает `system / fastboot / recovery / fastbootd / meta` с опцией `--via` (para/misc/da/xml/preloader).
- **Интерактивная файловая система** — `fs_shell` просматривает ext4 внутри `super` прямо на устройстве (`ls` / `cd` / `cat` / `cp` / `tree` / `info`) без предварительной загрузки образов.
- **Извлечение Preloader** — `dumppreloader` отправляет payload через BROM-эксплойт для дампа Preloader.
- **Чтение / запись памяти** — `peek` / `poke` напрямую обращаются к памяти eMMC.
- **Повтор сессии и продолжение** — сессия DA сохраняется между командами (`.state`); прерванная передача (`Ctrl+C`) продолжается с точки прерывания.
- **Автоматическая установка драйвера** — при первом запуске `wdi-rs` создаёт, подписывает и устанавливает драйвер WinUSB; Zadig не нужен.
- **Динамическая загрузка чипов** — соответствие чип/payload определяется во время выполнения из `data/sdata.json`; модели не захардкожены.
- **Детерминированный планировщик** — планировщик R9-M0 использует риско-устойчивый MDP с машинно-проверенной моделью Lean в [`formal/`](formal/README.md).

## Архитектура

```mermaid
flowchart LR
    CLI[cmd / CLI] --> Exec[exec: Planner + Executor]
    Exec --> Ops[ops: capability-driven operations]
    Exec --> Core[core: Plan / Capability / Device]
    Ops --> Session[session: Real / Sim]
    Session --> Engine[da::engine: BROM / DA state machine]
    Engine --> Transport[transport: WinUSB / Serial / Virtual]
    Ops --> Fs[fs: ext4 / f2fs]
    Ops --> Sec[security: seccfg / AVB]
    CLI --> I18n[i18n: 6 languages]
```

Направление зависимостей: `core ← transport ← da ← exec/ops ← cmd`. Любая операция может быть проверена офлайн через тот же исполнитель с помощью `--sim`.


Слой файловых систем и контейнеров — чтение и запись ext4 / f2fs / erofs, Android sparse,
GPT, vendor_boot, OTA payload, super/LP metadata и кодеки сжатия — предоставляется
сопутствующим проектом **[fs_toolkit-rs](https://github.com/WUNELEZI1/fs_toolkit-rs)** (без сторонних зависимостей, MIT).
В `Cargo.toml` закреплён конкретный commit; первая сборка загрузит его, последующие используют кеш Cargo.

## Поддерживаемые чипы

| Чип | Платформа | Статус |
|-----|-----------|--------|
| MT6768 | Helio G85 / G88 | ✅ Поддерживается |
| MT6769 | Helio G85 / G88 series | ✅ Поддерживается |
| MT6771 | Helio P60 / P70 | ✅ Поддерживается |
| MT8183 / MT8385 / MT8666 | Helio P60/P70/G80 series | ✅ Поддерживается |

Дополнительные чипы покрываются динамической таблицей в `sdata.json` (сейчас 6 чипов MediaTek). Актуальный список — поле `support_chip` в `data/sdata.json`.

## Загрузка и установка

1. Скачайте последний архив из [Releases](../../releases) и распакуйте куда угодно.
2. Выключите устройство, зажмите **Громкость вверх + Громкость вниз** и подключите USB для входа в **режим BROM** (или ничего не нажимайте для режима Preloader).
3. Откройте терминал **от имени администратора** (рекомендуется PowerShell).
4. При первом запуске драйвер WinUSB устанавливается автоматически; если не получилось, используйте `drivers/installer_x64.exe` для ручной установки.

## Быстрый старт

```powershell
# Вывести таблицу разделов (также создаёт scatter.txt)
.\mtkclient-rs.exe printgpt

# Прочитать boot_a в локальный образ
.\mtkclient-rs.exe r boot_a boot_a.img

# Записать boot_a обратно
.\mtkclient-rs.exe w boot_a boot_a.img

# Стереть lk_b
.\mtkclient-rs.exe e lk_b

# Перезагрузить в fastboot
.\mtkclient-rs.exe reboot fastboot

# Разблокировать Bootloader (seccfg HACC)
.\mtkclient-rs.exe zyb seccfg unlock

# Просмотреть файловую систему внутри super
.\mtkclient-rs.exe fs_shell
```

## Справочник команд

| Команда | Описание |
|---------|----------|
| `r <раздел> [файл]` | Прочитать раздел в локальный образ |
| `w <раздел> <файл>` | Записать локальный образ в раздел |
| `e <раздел>` | Стереть раздел |
| `printgpt` | Вывести GPT и создать `scatter.txt` |
| `r gpt` | Дамп сырых данных GPT (MBR + заголовок + записи) |
| `reboot [режим] --via <метод>` | Перезагрузка (system/fastboot/recovery/fastbootd/meta) |
| `zyb seccfg unlock/lock` | Разблокировка/блокировка через HACC |
| `zyb oem unlock/lock` / `frp` | Разблокировка FRP/OEM и повторная блокировка |
| `zyb vbmeta` | Патч vbmeta для отключения/включения AVB |
| `zyb erase_data` / `wipe_data` | Стирание userdata и др. (сброс до заводских) |
| `zyb get_build_prop` | Прочитать `build.prop` напрямую из раздела |
| `slot show/a/b` | Показать/переключить слот A/B |
| `multi` | Выполнить несколько команд в одной сессии DA |
| `adb` | Включить отладку ADB в режиме DA |
| `fs_shell` | Интерактивный просмотр ext4 внутри `super` |
| `dumppreloader` | Извлечь Preloader через BROM-эксплойт |
| `peek` / `poke` | Чтение / запись памяти eMMC |
| `r boot1/boot2/rpmb` | Прочитать специальные разделы |
| `r/w system/vendor/product/system_ext` | Чтение/запись динамических разделов внутри `super` |

Общие опции: `--mode brom|preloader|auto` задаёт режим подключения; `--da_x_speed <n>` задаёт скорость DA; `--data-dir <путь>` переопределяет каталог данных.

## Структура каталога данных

Ресурсы в `data/` (payload, DA, таблица чипов) должны лежать рядом с исполняемым файлом:

```text
mtkclient-rs.exe
data/
├── generic/
│   └── payload_xxx.bin        # универсальный payload
├── {chip}/                    # payload для конкретного чипа, напр. mt6768/mt6768_payload.bin
│   └── mtxxx.bin
├── MTK_DA_V5.bin              # DA-агент (основной компонент, не удалять)
└── sdata.json                 # динамическая таблица чипов (support_chip / payloads)
```

> `data/` — «живая» конфигурация, она не хранится в репозитории. Разместите её самостоятельно при развёртывании или переключении сборок `--release`.

## Сборка из исходников

```bash
# Нужна nightly-тулчейн Rust (см. rust-toolchain.toml)
git clone https://github.com/WUNELEZI1/mtkclient-rs.git
cd mtkclient-rs
cargo build --release

# Результат: target/release/mtkclient-rs.exe
# Поместите каталог data/ рядом с исполняемым файлом
```

Документация API: `cargo doc --no-deps --open` (результат в `target/doc/mtkclient_rs/`).

## Проверка релиза

Каждый релиз с тегом содержит:

- `SHA256SUMS.txt` — SHA-256 всех артефактов;
- `sbom.cdx.json` — SBOM CycloneDX 1.5;
- подписанный Authenticode `mtkclient-rs.exe`, если настроен сертификат.

Проверка: `sha256sum -c SHA256SUMS.txt`. Подробнее: [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md).

## Предупреждение о безопасности и законе

- Инструмент предназначен **только для владельцев устройств**: обучение, исследования, ремонт и резервное копирование.
- Операции записи, стирания и разблокировки **необратимы**. Перед работой сделайте резервную копию и проверьте образы.
- **Не отключайте USB** во время операции.
- Соблюдайте законы своей страны/региона. Не используйте инструмент на устройствах, на которые у вас нет разрешения.

## Лицензия

[GPL-3.0-or-later](LICENSE) · Авторы: sky и cfk99
