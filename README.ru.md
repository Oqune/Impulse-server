<div align="center">

<img src="assets/brand/readme-banner.png" alt="Impulse Server" width="100%">

# Impulse Server

**Исследовательский WebTransport (QUIC) релей для зашифрованного обмена сообщениями**

[English](README.md) | [**Русский**](README.ru.md)

[![Rust](https://img.shields.io/badge/Rust-1.88%2B-DEA584?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Transport](https://img.shields.io/badge/Transport-WebTransport%20%2F%20QUIC-00E5FF)](https://w3c.github.io/webtransport/)
[![Security](https://img.shields.io/badge/Security-Encrypted%20Content%20Relay-22c55e)](#безопасность)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/Oqune/Impulse-server/actions/workflows/server-build.yml/badge.svg)](https://github.com/Oqune/Impulse-server/actions/workflows/server-build.yml)
[![Release](https://img.shields.io/github/v/release/Oqune/Impulse-server?label=latest&color=7928CA)](https://github.com/Oqune/Impulse-server/releases)

</div>

> **Статус прототипа:** Исследовательский релей для сообщений в изолированных сетях; он не сертифицирован и не подтверждён для критической инфраструктуры или высоконадёжной эксплуатации. Релей не расшифровывает тела сообщений, но видит идентификаторы маршрутизации и время и рассылает пакеты подключённым клиентам. Согласование гибридного постквантового TLS в runtime не верифицировано.
>
> Android-клиент: [Oqune/Impulse-client](https://github.com/Oqune/Impulse-client).

---

### Архитектурные спецификации

| Параметр | Реализация | Описание |
| :--- | :--- | :--- |
| **Сетевой стек** | `wtransport` 0.7 (QUIC / TLS 1.3) | Единый UDP-порт (по умолчанию 4433), Dual-Stack IPv4/IPv6 (`[::]:4433`, fallback на `0.0.0.0:4433`), миграция соединений |
| **Приватность релея** | Релей зашифрованного содержимого | Тела сообщений непрозрачны; внешние идентификаторы видимы; пакеты рассылаются подключённым клиентам |
| **Аутентификация** | Argon2id v19 + HMAC-SHA-256 | Для генерируемых хэшей — базовые OWASP параметры ($m=47104, t=3, p=1$); допустимые параметры конфигурации ограничены диапазонами $m=47104..65536$, $t=3..6$, $p=1..2$ и передаются клиенту в `AuthChallenge`. |
| **TLS-сертификаты** | ECDSA P-256 (самоподписанные) | Срок действия 14 дней, авто-ротация на лету с перекрытием 4 дня |
| **Хранение сообщений**| Кольцевой буфер в RAM | Монотонные 64-битные sequence ID, TTL 72 ч, не более 10 000 сообщений, суммарно 64 МиБ payload, не более 1 МБ на payload |
| **Управление** | Трёхколоночный TUI (`ratatui`) | Дашборд телеметрии, ASCII QR для TOFU, монитор сессий |

---

## Обзор

Impulse — исследовательский relay-прототип для зашифрованного обмена сообщениями.
Клиенты шифруют тела локально; релей видит внешние идентификаторы отправителя и
получателей и временные метки, хранит пакеты в RAM (настроенный TTL 72 ч) и
рассылает их подключённым клиентам. Выбор получателя и расшифрование выполняются
на клиентах. Метаданные и связи между участниками этим не скрываются.

Ключевые архитектурные решения:

- **Транспорт:** только WebTransport поверх QUIC (`wtransport` 0.7), TLS 1.3 обязателен.
- **Протокол:** length-prefixed бинарные фреймы, опкоды `0x11`–`0x34`, little-endian.
- **Аутентификация:** `AuthChallenge` (0x11) с 16-байтным nonce, Argon2id-солью и параметрами →
  клиент отвечает HMAC-SHA-256 (`Auth`, 0x12) → проверка в constant time.
- **TLS / Сертификаты:** самоподписанные **ECDSA P-256**, срок **14 дней**,
  автоматическая ротация с **4-дневным окном перекрытия**. PEM сохраняется с
  правами `0600` (Unix) / эксклюзивным DACL (Windows).
- **TOFU:** QR-код с `impulse-cert:<sha256>`; клиенты закрепляют
  `serverCertificateHashes`. Ротация анонсируется через `NewCertHash` (0x22).
- **Хранилище:** in-RAM ring buffer, TTL 72 ч, ограничение `10_000` сообщений и
  **64 МиБ суммарно по payload** (overhead записей не включён), `1 MB` на payload.
- **Relay:** broadcast + bounded paging `Sync { last_seen_id }` — до 499 сообщений
  и 4 МиБ на `SyncResponse`; одновременно допускается 16 Sync и 16 буферизованных
  encoded frames (максимум 64 МиБ encoded Sync frames в работе). Для Sync и
  write/flush каждого ответа установлен deadline 30 с. Replay key exchange
  ограничен 16 пакетами / 64 КиБ на сессию; кеш удаляется при disconnect.
- **Администрирование:** адаптивная **трёхколоночная TUI** — Info/QR/Cert |
  Users + Sessions | Logs — с живой статистикой пользователей, фильтрами логов,
  поиском и фокусом на QR.

## Сборка и запуск

```bash
cargo build --release
./target/release/impulse-server
```

При первом запуске (нет `config.toml`, нет `--password-hash`) сервер
интерактивно запрашивает пароль клиента, записывает минимальный `config.toml`
и стартует. Для явной настройки:

```bash
./target/release/impulse-server --init
```

`--init` запрашивает пароль и, опционально, адрес привязки, каталог
сертификатов и дополнительные SAN, затем записывает `config.toml` (`--force`
перезаписывает). В средах без терминала (systemd, Docker) хэш пароля нужно
настроить заранее — сервер отказывается стартовать без него:

```bash
./target/release/impulse-server --hash-password yourpassword
```

CLI-флаги всегда переопределяют конфиг; `--license` выводит текст лицензии MIT.

| Флаг | Короткий | Описание | По умолчанию |
|------|----------|----------|-------------|
| `--bind`, `--host` | | Адрес или хост привязки (Dual-Stack IPv4/IPv6 `[::]:4433`, fallback на `0.0.0.0:4433`) | из конфига / `[::]:4433` |
| `--port` | `-p` | Порт WebTransport (QUIC) | из конфига / `4433` |
| `--cert-dir` | | Каталог для генерируемых сертификата/ключа | `cert_data` |
| `--san` | | Дополнительный SAN (DNS или IP) для самоподписанного сертификата (повторяемый) | _нет_ |
| `--password-hash` | | Argon2id хэш пароля клиента (обязателен) | _нет_ |
| `--config` | | Путь к TOML-конфигу; авто-поиск `config.toml` в рабочем каталоге, затем рядом с исполняемым файлом | авто-поиск |
| `--init` | | Интерактивно создать `config.toml` (пароль, адрес, SAN), затем выйти | _нет_ |
| `--force` | | Перезаписать существующий `config.toml` при использовании с `--init` | _нет_ |
| `--license` | | Вывести текст лицензии MIT и выйти | _нет_ |

`password_hash` **обязателен** — небезопасного значения по умолчанию нет.
Настройте его через `--init`, `--password-hash <hash>` или
`server.password_hash` в `config.toml`.

## Продакшен-развёртывание

### Требования

- **Rust 1.88+** (edition 2024) для сборки из исходников.
- **Доступный по UDP** порт (QUIC работает поверх UDP). Откройте/пробросьте его
  в фаерволе / security groups.
- **Root/administrator НЕ требуется** — используйте высокий порт (например,
  `4433`) вместо `443`. QR/TOFU-поток позволяет доверять самоподписанному
  сертификату, поэтому публичный CA не нужен.

Запускайте с `RUST_LOG=info` (или `warn`), чтобы избежать I/O от hex-дампа
debug-уровня; фильтр применяется и к потоку логов в TUI. Rolling-логи пишутся в
`logs/` (суточная ротация, retention 7 дней).

```bash
RUST_LOG=info ./target/release/Impulse-server --config config.toml
```

### Systemd-сервис (Linux)

Создайте `/etc/systemd/system/impulse-server.service`:

```ini
[Unit]
Description=Impulse Server
After=network.target

[Service]
Type=simple
User=impulse
WorkingDirectory=/opt/impulse-server
ExecStart=/opt/impulse-server/Impulse-server --config /opt/impulse-server/config.toml
Restart=on-failure
RestartSec=5
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now impulse-server
```

### Docker

```dockerfile
FROM rust:1.88-slim AS builder
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/Impulse-server /usr/local/bin/impulse-server
COPY config.toml /etc/impulse-server/config.toml
VOLUME /var/lib/impulse-server/cert_data /var/log/impulse-server
EXPOSE 4433/udp
ENV RUST_LOG=info
ENTRYPOINT ["impulse-server", "--config", "/etc/impulse-server/config.toml"]
```

```bash
docker build -t impulse-server .
docker run -d \
  --name impulse \
  --restart unless-stopped \
  -v cert_data:/var/lib/impulse-server/cert_data \
  -v impulse_logs:/var/log/impulse-server \
  -p 4433:4433/udp \
  impulse-server
```

### NixOS

```console
$ nix build github:Oqune/Impulse-server
$ ./result/bin/impulse-server --help
```

Или установите в свой профиль:

```console
$ nix profile install github:Oqune/Impulse-server
```

### Фаервол

QUIC использует UDP. Убедитесь, что выбранный порт открыт:

```bash
# ufw (Ubuntu/Debian)
sudo ufw allow 4433/udp

# firewalld (RHEL/CentOS/Fedora)
sudo firewall-cmd --add-port=4433/udp --permanent && sudo firewall-cmd --reload

# Windows PowerShell
New-NetFirewallRule -DisplayName "Impulse QUIC" -Direction Inbound -Protocol UDP -LocalPort 4433 -Action Allow
```

## Платформы и загрузка

Impulse-server написан на переносимом Rust (edition 2024). На каждом теге релиза
CI собирает релизные бинарники для целей ниже.

| Платформа | Target triple | Сборка | Runtime-тест | Примечания |
|-----------|---------------|--------|--------------|------------|
| Linux (x86-64) | `x86_64-unknown-linux-gnu` | CI сборка | CI `cargo test` | Рекомендуется для серверов |
| Linux (ARM64) | `aarch64-unknown-linux-gnu` | CI сборка (cross) | Только сборка | AWS Graviton, Pi 4 (64-bit); ожидается стабильным, не тестирован в CI |
| Linux (ARMv7) | `armv7-unknown-linux-gnueabihf` | CI сборка (cross) | Только сборка | Pi 2/3, 32-bit OS; ожидается стабильным |
| Linux (RISC-V 64) | `riscv64gc-unknown-linux-gnu` | CI сборка (cross) | Только сборка | VisionFive 2; ожидается стабильным |
| Windows (x86-64) | `x86_64-pc-windows-msvc` | CI сборка | Только сборка | Консольное приложение, бинд на UDP/QUIC |
| Windows (ARM64) | `aarch64-pc-windows-msvc` | CI сборка | Только сборка | Устройства на Windows on ARM |
| FreeBSD / BSD | `x86_64-unknown-freebsd` | Нет в CI | Вручную | У `aws-lc-sys` нет FreeBSD sysroot для кросса; нужен нативный тулчейн |

**Легенда:** «CI сборка» = скомпилировано пайплайном; «runtime-тест» = `cargo test`
реально выполнен на этой цели. Только `x86_64-unknown-linux-gnu` гоняет тесты в
CI; кросс- и Windows-цели компилируются, но их тесты в пайплайне не запускаются —
ожидается работоспособность (тот же Rust/QUIC код), но **не** верифицированы CI
дальше успешной сборки.

Готовые бинарники для всех CI-целей прикреплены к каждому GitHub Release;
`.deb`/`.rpm` пакеты собираются **только для Linux x86-64 и ARM64**. Артефакты
следуют схеме `ImpulseServer-<версия>-<os>-<arch>.<ext>`, например
`ImpulseServer-2.7.2-linux-amd64.tar.gz` или
`ImpulseServer-2.7.2-windows-arm64.zip`. Архивы содержат только бинарник и
`LICENSE` — конфиг создаётся при первом запуске или через `--init`.

**Android-клиент** (отдельный репозиторий, `Oqune/Impulse-client`): релизные APK
собираются локально и заливаются в GitHub Releases по ABI (arm64-v8a, armeabi-v7a,
x86_64, x86 + universal). JVM unit-тесты проходят; on-device/instrumented тесты и
широкое полевое тестирование на устройствах **не** автоматизированы — см. README
клиента для текущего статуса поддержки устройств.

## Протокол (бинарный, little-endian)

Все фреймы: `[opcode: u8][...поля]`. Length-prefixed блобы — `u32 len` затем `len` байт.

| Opcode | Домен | Напр. | Имя | Поля |
|--------|-------|-------|-----|------|
| `0x11` | Auth | S→C | AuthChallenge | 16 байт nonce + `u32 LE salt_len`, `salt_len` байт B64 Argon2id соли + `u32 LE params_len` + параметры |
| `0x12` | Auth | C→S | Auth | `u32 LE hmac_len=32` + 32 сырых байта HMAC-SHA-256 доказательства |
| `0x13` | Auth | S→C | AuthResult | `u8` статус (`0x01`=успех, `0x00`=ошибка) + опциональный `len`-prefixed текст ошибки |
| `0x21` | Session | обе | Heartbeat | `u64` client_timestamp (эхо-ответ) |
| `0x22` | Session | S→C | NewCertHash | ровно 32 сырых байта SHA-256 + `u64` unix expiry |
| `0x23` | Session | обе | Disconnect | без payload (корректное закрытие с любой стороны) |
| `0x31` | Data | C→S / S→C | KeyExchangeKemDsa | комбинированный ML-KEM + Dilithium3 публичные ключи (ретранслируется атомарно) |
| `0x32` | Data | C→S / S→C | Data | C→S: `len`-prefixed payload. S→C: `u64 id`, `u64 ts`, `len`-prefixed payload |
| `0x33` | Data | C→S | Sync | `u64` last_seen_id |
| `0x34` | Data | S→C | SyncResponse | `u32` count, затем для каждого сообщения: `u64 id`, `u64 ts`, `len`-prefixed payload |

Авторитетный список — enum `Opcode` в `src/protocol.rs`; он ОБЯЗАН оставаться синхронизированным с `transport/Protocol.kt` клиента. Неизвестные/невалидные опкоды от клиента закрывают соединение.
клиент обязан открыть stream за 15 с; challenge/auth без аутентификации имеют
абсолютный дедлайн 30 с; аутентифицированный idle stream закрывается через
300 с. Одновременно допускается до 1024 сессий; IP ограничен 10 подключениями
за 10 с. Буфер незавершённого входящего фрейма ограничен 8 МиБ на сессию,
суммарный budget reader buffers — 512 МиБ (это не лимит всей памяти процесса).
Операция Sync и write/flush каждого ответа ограничены 30 с; один ответ не больше
4 МиБ и 499 сообщений. Парсер проверяет длину payload до аллокации, предотвращая
DoS раздутыми length-префиксами.

## Безопасность

- Обязательный QUIC/TLS 1.3 транспорт (WebTransport).
- Краткоживущие ECDSA P-256 сертификаты (14 дн.) с автоматической ротацией
  (4 дн. перекрытие), применяемой к **рабочему** TLS resolver'у без рестарта и
  анонсируемой через `NewCertHash`.
- TOFU pinning отпечатка через QR-код + `NewCertHash`.
- Согласование гибридного постквантового TLS в runtime и тестовых материалах не верифицировано.
- Тела сообщений не расшифровываются релеем; внешние идентификаторы и время видимы, пакеты рассылаются подключённым клиентам.
- Эфемерное RAM-only хранилище, TTL 72 ч, максимум 10 000 сообщений и 64 МиБ
  суммарных retained payload bytes (overhead контейнеров учитывается отдельно);
  лимит одного payload — 1 МБ.
- Пароли хранятся как Argon2id-хэши; сравнение HMAC в constant time.
- Per-IP rate limiting (10 соединений / 10 с) и лимит сессий против DoS.
- Неактивные сессии закрываются через 300 с.
- Файл приватного ключа `0600` на Unix; эксклюзивный DACL на Windows.
- Открытый текст, пароли и полезные нагрузки не логируются.

## Корректное завершение работы

`Ctrl+C` / `SIGTERM` (или `q` в TUI) останавливает приём новых сессий и
дренирует активных writer'ов. Логи ротируются ежедневно в `logs/` с retention
7 дней.

## Структура проекта

```
src/
  cert/        — генерация ECDSA P-256 сертификатов, ротация, TOFU отпечаток, FS персист
  storage/     — эфемерный in-RAM лог (TTL 72ч, 10 000 записей / 64 МиБ payload)
  protocol.rs  — бинарные wire-фреймы; framing/limits находятся в protocol/
  relay/       — WebTransport эндпойнт, обработка сессий, auth и broadcast relay
  ui/          — терминальный UI: панели Server/Users/Sessions, логи, TOFU QR и live stats
  logging/     — мост tracing → TUI / rolling-файл
  config/      — разбор CLI и загрузка config.toml
  cli/         — first-run и --init wizard'ы, запись конфига
  lib.rs       — связка + run() entry point
  main.rs      — бинарный entry point
tests/         — интеграционные тесты (handshake, relay, config, storage)
```

## Лицензия

MIT — см. [LICENSE](LICENSE).

Перед сборкой DEB/RPM выполните `python3 scripts/notices.py`.
См. [проверку лицензий и синхронизации](docs/audit/2026-12-16-maintenance.md).
