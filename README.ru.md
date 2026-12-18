# GoodTop GT-ST024M — экспериментальный SSH

[English](README.md) | Русский

Разработка SSH-доступа к CLI свитча GoodTop GT-ST024M / RTL8372N на базе
RTLPlayground. Ветка `integration/goodtop-ssh` содержит перенос существующего
SSH-эксперимента на зафиксированный upstream.

**Статус на 18.12.2026: этапы A/B завершены, прототип проверен вне устройства.
К установке на рабочий свитч и доверенному использованию он не готов.**
SSH исключён из сборки по умолчанию. Один `SSH=1` отклоняется;
`SSH=1 SSH_LAB=1` явно включает лабораторный вариант с
известным общим development host key и ещё не обоснованным источником
случайности. На реальном GoodTop эта версия не запускалась.

**Обязательный итог:** добавить в свитч публичный Ed25519-ключ владельца и
входить с ПК без пароля. Приватный ключ остаётся на ПК. Вход пользовательским
ключом пока не реализован; подпись ключом сервера и парольный вход это
требование не закрывают.

### Ход этапа C

Общий ключ сервера изолирован в защищённом флагом тестовом fixture.
POSIX-инструмент offline provisioning проходит 25 проверок на временных ключах,
включая сверку fingerprint через OpenSSH, повреждение и небезопасные файлы.
Пять проверок политики отклоняют неподдерживаемые рабочие сборки.
Этот инструмент создаёт запись ключа сервера, а не ключ доступа владельца,
и ничего не записывает в свитч.

Измеряются отдельные SSH off/lab и HEALTH-профили. Дамп HEALTH доработан для
двух TCP-слотов; размещение его параметра исправляет нехватку direct RAM.
Инвентаризация стека указывает пробелы доказательства, а не допускает рабочую
поставку. RNG, flash-хранилище ключей и полный stack/IRQ bound остаются открыты:
[подробности этапа C](doc/goodtop-ssh-security.md).

## Что реализовано

- SSHv2 transport с Curve25519, Ed25519 host signature и ChaCha20-Poly1305;
  один SSH engine, CLI shell/exec и парольная авторизация в унаследованном
  экспериментальном коде. Полный успешный вход/exec ещё требует E2E-проверки.
- Интеграция с текущими uIP, HTTP sessions, CLI и циклом `idle()` upstream.
  При SSH включены два общих TCP-слота для HTTP и SSH; поддержка второго
  одновременного SSH-сеанса не добавлялась.
- Раздельный захват вывода HTTP/SSH и контроль владельца HTTP-ответа.
  Регрессии проверяют сохранность ciphertext при retransmit и partial ACK.
- Сохранены текущие board definition GoodTop, startup/IRQ, таймеры/RTO,
  CLI, flash/updater, обработка management VLAN и исправления границ пакетов
  и upload. Старое дерево прошивки целиком не переносилось.
- Повторно используется upstream ChaCha workspace `0xbf00` и его ASM;
  добавлены проверки layout и тест производственного C-адаптера.
- SHA256/SHA512 размещены в BANK3 с банковыми вызовами. Проверка `.map`
  останавливает сборку при переполнении банков или пересечении обычного XDATA
  с ChaCha workspace; штатная проверка imagebuilder сохранена.

Это CLI управления свитчем, а не Linux shell. SFTP/SCP, forwarding,
многопользовательская модель и несколько SSH engines не входят в текущий объём.

## Исходники и авторство

| Источник | Зафиксированный коммит | Назначение |
| --- | --- | --- |
| [RTLPlayground/firmware](https://github.com/RTLPlayground/firmware) | `6c88706d8c542c971ee79d51da42520c98b59e3f` | База интеграции |
| [DrDoof/RTLPlayground](https://github.com/DrDoof/RTLPlayground/tree/test/ssh) | `ab2af23a182789d9b4f0c6e162dc91694b580e58` | Исходный SSH/crypto experiment, d00f/DrDoof |
| [avicarmeli/RTLPlayground](https://github.com/avicarmeli/RTLPlayground/tree/contrib/ssh-checkpoint5e) | `1c1dcf47903bf8783cf9bcff540bea9276661151` | Checkpoint 5E, hardening и portable tests |

Перенос сохранён коммитами `b8b7100` и `75751d4` с указанием соавторов.
Лицензии и исходное авторство сохранены. Ветки `source/drdoof-ssh` и
`source/ssh-checkpoint5e` содержат исходные истории, `main` — зафиксированный
upstream. Прежняя рабочая ветка сохранена тегом
`archive/goodtop-ssh-before-integration`;
актуальная интеграция находится здесь, в `integration/goodtop-ssh`.

Подробности: [архитектура и таблица различий](doc/goodtop-ssh-integration.md),
[исторические заметки Checkpoint 5E](doc/ssh-experimental.md),
[сводка измеренных результатов](doc/goodtop-ssh-validation.json).
Исторические испытания другой платы не считаются испытаниями GoodTop.

## Сборка

Нужен Linux checkout с настоящими symlink. Windows-копию, где ссылки
представлены текстовыми файлами, нельзя использовать как исходники сборки.

```sh
git clone --branch integration/goodtop-ssh --single-branch \
  https://github.com/Arleckin75/rtlplayground-ssh.git
cd rtlplayground-ssh

# Зависимости и детали SDCC описаны в README.md, в upstream-разделе.
# Первый make собирает SDCC 4.6.0 с патчами проекта.
make -j2 CI=1 MACHINE=GOODTOP_GT_ST024M SSH=0 BUILDDIR=output/ssh-0
make -j2 CI=1 MACHINE=GOODTOP_GT_ST024M SSH=1 SSH_LAB=1 BUILDDIR=output/ssh-1
```

Цель — `GOODTOP_GT_ST024M`, плата `PCB_SWTG024AS_A_V2_0_1_19650`, RTL8372.
Результаты находятся в отдельных `output/ssh-0/` и `output/ssh-1/`, в том числе
`.bin`, `.map`, `.mem` и `.asm`. `CI=1` включает warnings-as-errors.
Используется публичная `config.txt` репозитория; это не конфигурация вашей сети.
Приведённые команды только собирают образы и не прошивают устройство.

## Offline-тесты

Нужны GCC, Clang с ASan/UBSan, Python 3 с пакетом `cryptography`, OpenSSH client
и make. Для subsystem suite используется штатный upstream GCC: Clang 14
отвергает существующий пустой `default:` в `page_impl.c`.

```sh
python3 test/ssh_host/run_regression.py
```

По умолчанию новая длительная fuzz-кампания не запускается. Обычный runner
содержит штатные детерминированные случаи; отдельная кампания задаётся явно:

```sh
python3 test/ssh_host/run_regression.py --fuzz-runs 50000
```

В среде проверки sanitizer/PIE давал SIGSEGV даже для пустой программы.
Если это воспроизводится в вашей среде, можно включить non-PIE только для
host-тестов, сохранив ASan/UBSan и системный ASLR:

```sh
mkdir -p output/host-nopie
for cc in gcc clang; do
  compiler="$(command -v "$cc")"
  printf '#!/bin/sh\nexec "%s" -fno-pie -no-pie "$@"\n' "$compiler" \
    > "output/host-nopie/$cc"
  chmod +x "output/host-nopie/$cc"
done
PATH="$PWD/output/host-nopie:$PATH" python3 test/ssh_host/run_regression.py
```

Команды, exit codes и логи шагов записываются в `output/ssh-regression/`.
UBSan findings останавливают runner. Portable crypto backend и модель ASM ABI
проверяют C-код и соглашения об обмене данными; исполнения target ASM они не
заменяют.

## Проверенные результаты

Результаты ниже относятся к чистому коммиту **`75751d4`**, Debian 12,
SDCC 4.6.0 #16555 с патчами проекта, GCC 12.2, Clang 14.0.6, Python 3.11.2,
cryptography 38.0.4 и OpenSSH 9.2p1. Host-тесты использовали non-PIE с
ASan/UBSan. Более поздние изменения документации не являются повторной сборкой
этого коммита; версия и хеш нового образа могут отличаться.

| Проверка | Результат |
| --- | --- |
| Парсер | 907 assertions и 20000 deterministic cases |
| Владение выводом | 31 ownership check |
| Реальный uIP + HTTP + SSH | Retransmit, partial ACK, output ownership и deadlines прошли |
| Текущий upstream HTTP/TCP/upload bench с SSH и двумя слотами | 125 checks прошли |
| Производственный ChaCha C-адаптер | 48 сравнений с независимым cryptography прошли |
| Crypto differential | По 2356 cases для обычного и sanitized backend |
| Ed25519 / SHA | RFC8032 vectors 1–3 и 84 SHA streaming cases прошли |
| OpenSSH loopback | 4 последовательных KEX и зашифрованных отказа auth |
| Upstream subsystem suite | 14 групп, STP/LACP sandbox прошли |
| GoodTop SSH off/on | Обе `CI=1` сборки без предупреждений прошли |
| Образы | 524288 байт, модель, заголовок `004002`, CRC16 `0xb001` проверены |

OpenSSH fixture пока **не проверяет успешный login/exec**. Часть транспортных
тестов задаёт authenticated state для изоляции transport ownership; это не
доказательство успешной сквозной авторизации.

### Память

Все значения размеров в байтах; остаток банка считается относительно окна 49152.

| Профиль | Static XDATA | Область стека | Initial SP | BANK1 остаток | BANK2 остаток | BANK3 остаток | BANK4 остаток |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| SSH off | 16777 | 148 | `0x6b` | 8246 | 9482 | 16873 | 28425 |
| SSH on | 24911 | 133 | `0x7a` | 7688 | 9482 | 7313 | 5017 |

SSH добавляет 8134 байта XDATA. Область стека 133 байта — это выделенный диапазон,
не доказанный свободный запас. Анализ максимальной глубины должен учитывать
ISR, bank-call overhead, overlay и повторный вход через CLI/idle.

Первоначальный перенос дал BANK4=53554 и был отклонён imagebuilder. Размещение
SHA в BANK3 устранило переполнение; новая map-проверка также отвергает исходную
переполненную карту. Новый ChaCha-тест выявил UB в `wstate[64+i]`; доступ
исправлен через байтовое представление всей структуры и перепроверен UBSan.

### Хеши контрольных образов `75751d4`

Одинаковое имя `rtlplayground-v0.1.0-75751d4-GOODTOP_GT_ST024M.bin` относится к
двум разным файлам в отдельных каталогах профилей:

- SSH off SHA256: `9255f467568dbcf6bec2c4cce5dbf6a7d7824161063e9090e7af39c6b152c9a3`;
- SSH on SHA256: `772cad5024718b9d5cabd696c9fc5caca2e91d430604b4fe4b6e23ae08876840`.

Это идентификаторы лабораторных результатов, а не рекомендация к установке.
Образы и журналы среды сборки не включены в Git; публикуется сводка измерений.

## Что ещё нужно сделать

| Этап | Состояние |
| --- | --- |
| A — baseline legacy SSH off/on и upstream | Завершён |
| B — перенос на upstream, regression tests и target builds | Завершён |
| C — ключи, RNG, stack/IRQ bound | В работе; рабочая поставка заблокирована |
| D — strict KEX/rekey, auth, CLI и lifecycle | Не завершён |
| E — полная offline-приёмка, включая успешный E2E login/exec | Не завершён |
| F — реальный GoodTop, VLAN/HTTP/forwarding и recovery | Не выполнялся |
| G — приёмка и выпуск | Не выполнялся |

Обязательные незакрытые вопросы: уникальный host key и его сохранение,
непредсказуемые эфемерные ключи после reboot/power loss, строгая проверка
идентичности пользователя, сравнение пароля и пределы попыток, strict KEX,
rekey, полный стек с ISR и bank calls. Сохраняется номинальный 30-секундный
TCP idle timeout. Вход публичным ключом владельца теперь обязателен для приёмки,
но ещё не реализован. Реальные VLAN, forwarding и восстановление устройства не проверены.

Обновление рабочего свитча требует отдельного решения и доступного способа
восстановления. Наличие HTTP updater само по себе восстановление не гарантирует.

Исходная [документация RTLPlayground на английском](README.md#rtlplayground--upstream-documentation) сохранена в основном README.
