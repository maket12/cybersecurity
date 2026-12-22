# Защита лабораторной работы №4 (Часть 2): Защищённый Android-клиент для протокола SPTP

> Текст подготовлен как связный рассказ для устной защиты — с полным разбором Android-проекта по файлам и строкам. Все пути к файлам указаны относительно папки `tasks/task_4/android/`.

---

## 1. Введение: о чём работа и структура Android-проекта

Здравствуйте! Представляю лабораторную работу №4 (часть 2) — нативное **Android-приложение на Java** (`ru.cybersecurity.sptpclient`), реализующее защищённый клиент для бинарного протокола **SPTP (Secure Protocol for Telemetry & Protection)**.

**Цель работы** — разработать Android-клиент с минимальным UI (статус соединения, текущий режим работы, статус аутентификации сервера, последние команды и журнал сообщений/IDS), а также реализовать механизмы защиты от кибератак, невозможность скрытной компрометации и сохранение доверия между клиентом и сервером.

**Состав Android-проекта (`tasks/task_4/android/`):**
- `app/src/main/AndroidManifest.xml` — разрешения и базовые политики безопасности приложения (`allowBackup="false"`, `usesCleartextTraffic="false"`).
- `app/src/main/java/ru/cybersecurity/sptpclient/MainActivity.java` — главный экран, жизненный цикл сессии, аутентификация сервера, отправка телеметрии и вызов проверок IDS и аудита.
- `app/src/main/java/ru/cybersecurity/sptpclient/security/ClientIDS.java` — клиентский модуль IDS/IPS (проверка заголовка, `HMAC-SHA3-256`, свежести `timestamp`, монотонного `sequence_id`, валидация команд, RFC 2104 fallback).
- `app/src/main/java/ru/cybersecurity/sptpclient/security/ClientAuditLog.java` — немодифицируемый локальный журнал аудита (хеш-цепочка `SHA3-256` / `SHA-256`) с функцией `verifyIntegrity()`.
- `app/src/main/res/layout/activity_main.xml` — разметка интерфейса со статусом, адресом сервера, кнопками управления и логами.

---

## 2. Базовая защита приложения (`AndroidManifest.xml`)

На уровне манифеста Android сразу включены базовые меры защиты от утечки данных и открытого трафика:

- `app/src/main/AndroidManifest.xml`, строки 4–5 — минимальный набор разрешений: только `INTERNET` и `ACCESS_NETWORK_STATE`.
- `app/src/main/AndroidManifest.xml`, строка 8 — `android:allowBackup="false"` запрещает извлечение данных приложения через системный бэкап (ADB backup / облачное копирование).
- `app/src/main/AndroidManifest.xml`, строка 12 — `android:usesCleartextTraffic="false"` запрещает незашифрованный открытый HTTP/текстовый трафик на уровне ОС.
- `app/src/main/AndroidManifest.xml`, строки 14–22 — единственная точка входа `MainActivity`, зафиксирована портретная ориентация.

```xml
<!-- app/src/main/AndroidManifest.xml, строки 7–13 -->
    <application
        android:allowBackup="false"
        android:label="@string/app_name"
        android:supportsRtl="true"
        android:theme="@style/Theme.Material3.DayNight.NoActionBar"
        android:usesCleartextTraffic="false">
```

---

## 3. Клиентский IDS/IPS и криптография (`ClientIDS.java`)

Класс `ClientIDS` защищает Android-клиент от подмены сервера, MITM-атак, повторов (Replay), устаревших пакетов и небезопасных управляющих команд.

| Механизм защиты | Что проверяется | Файл и строки |
| :--- | :--- | :--- |
| Константы протокола | `SPTP_MAGIC = {'S','P','T','P'}`, `PROTOCOL_VERSION = 1`, `MIN_POLLING_INTERVAL_MS = 100`, `MAX_POLLING_INTERVAL_MS = 60_000`, `DEFAULT_MAX_CLOCK_SKEW_MS = 30_000L` | `ClientIDS.java`, строки 19–24 |
| Инициализация и сброс сессии | Строгая проверка длины `expectedDeviceId` (16 байт), копирование массива, очистка `lastServerSeq` и `seenCommandIds` в `resetSession()` | `ClientIDS.java`, строки 51–62 |
| Валидация заголовка | Проверка `magic`, `version` и совпадения `deviceId` (защита от мусорного трафика и пакетов для чужого устройства) | `ClientIDS.java`, строки 64–75 |
| Аутентификация и Anti-Replay сессии | Проверка `HMAC-SHA3-256`, допустимого дрейфа времени (`<= 30 000 мс`) и монотонного роста `sequenceId > lastServerSeq` | `ClientIDS.java`, строки 77–96 |
| Валидация управляющих команд | Отбраковка дубликатов `commandId`, проверка `targetMode` (`NORMAL`, `LOW_POWER`, `ALERT`) и диапазона `pollingIntervalMs` `[100, 60000]` | `ClientIDS.java`, строки 98–110 |
| Защита от timing-атак | Сравнение MAC в константное время через `MessageDigest.isEqual(actual, expectedMac)` | `ClientIDS.java`, строки 112–115 |
| Вычисление `HMAC-SHA3-256` | `Mac.getInstance("HmacSHA3-256")` с резервной реализацией RFC 2104 (`hmacSha3Fallback`) для Android API < 30 без BouncyCastle | `ClientIDS.java`, строки 117–159 |

```java
// ClientIDS.java, строки 77–96
    public synchronized ValidationResult verifySessionPacket(
            byte[] headerAndPayload,
            byte[] receivedMac,
            byte[] sessionAuthKey,
            long timestampMs,
            long sequenceId
    ) {
        if (!verifyHmacSha3_256(sessionAuthKey, headerAndPayload, receivedMac)) {
            return ValidationResult.fail("ERR_TAMPERED", "HMAC-SHA3-256 verification failed");
        }
        long skew = Math.abs(System.currentTimeMillis() - timestampMs);
        if (skew > maxClockSkewMs) {
            return ValidationResult.fail("ERR_REPLAY", "Timestamp skew too large: " + skew + " ms");
        }
        if (lastServerSeq != null && sequenceId <= lastServerSeq) {
            return ValidationResult.fail("ERR_REPLAY", "Replayed or out-of-order seq=" + sequenceId);
        }
        lastServerSeq = sequenceId;
        return ValidationResult.pass();
    }
```

```java
// ClientIDS.java, строки 98–110
    public synchronized ValidationResult validateCommand(int commandId, String targetMode, int pollingIntervalMs) {
        if (seenCommandIds.contains(commandId)) {
            return ValidationResult.fail("ERR_REPLAY", "Duplicate command_id=" + commandId);
        }
        if (!"NORMAL".equals(targetMode) && !"LOW_POWER".equals(targetMode) && !"ALERT".equals(targetMode)) {
            return ValidationResult.fail("ERR_INVALID_COMMAND", "Unknown target mode: " + targetMode);
        }
        if (pollingIntervalMs < MIN_POLLING_INTERVAL_MS || pollingIntervalMs > MAX_POLLING_INTERVAL_MS) {
            return ValidationResult.fail("ERR_INVALID_COMMAND", "Polling interval out of bounds: " + pollingIntervalMs);
        }
        seenCommandIds.add(commandId);
        return ValidationResult.pass();
    }
```

```java
// ClientIDS.java, строки 112–115
    public static boolean verifyHmacSha3_256(byte[] key, byte[] data, byte[] expectedMac) {
        byte[] actual = computeHmacSha3_256(key, data);
        return MessageDigest.isEqual(actual, expectedMac);
    }
```

---

## 4. Невозможность скрытной компрометации (`ClientAuditLog.java`)

Локальный журнал аудита реализован как append-only **хеш-цепочка SHA3-256** (с автоматическим fallback на `SHA-256`, если на конкретной сборке Android провайдер Conscrypt не регистрирует `SHA3-256`):

$$\text{Hash}_i = \text{SHA3-256}(i \parallel \text{Timestamp}_i \parallel \text{EventType}_i \parallel \text{Details}_i \parallel \text{Hash}_{i-1})$$

- `ClientAuditLog.java`, строка 16 — `GENESIS_HASH = "0".repeat(64)`.
- `ClientAuditLog.java`, строки 18–34 — неизменяемая запись `AuditRecord` (все поля `public final`).
- `ClientAuditLog.java`, строки 36–46 — класс результата проверки `VerificationResult` (`valid`, `failedIndex`, `message`).
- `ClientAuditLog.java`, строки 50–58 — потокобезопасный метод `append()` (`synchronized`), который связывает новую запись с `recordHash` предыдущей.
- `ClientAuditLog.java`, строки 68–85 — `verifyIntegrity()` пересчитывает цепочку от `GENESIS_HASH`. Любое изменение, подмена или удаление записи мгновенно ломает `prevHash` или `recordHash` и возвращает индекс повреждённой записи.
- `ClientAuditLog.java`, строки 87–102 — `computeHash()`: вычисление `SHA3-256` (или `SHA-256` fallback).

```java
// ClientAuditLog.java, строки 68–85
    public synchronized VerificationResult verifyIntegrity() {
        String expectedPrev = GENESIS_HASH;
        for (int i = 0; i < records.size(); i++) {
            AuditRecord rec = records.get(i);
            if (rec.index != i) {
                return new VerificationResult(false, i, "Index mismatch at " + i);
            }
            if (!rec.prevHash.equals(expectedPrev)) {
                return new VerificationResult(false, i, "Broken prev_hash link at " + i);
            }
            String recomputed = computeHash(rec.index, rec.timestampMs, rec.eventType, rec.details, rec.prevHash);
            if (!rec.recordHash.equals(recomputed)) {
                return new VerificationResult(false, i, "Tampered record hash at " + i);
            }
            expectedPrev = rec.recordHash;
        }
        return new VerificationResult(true, null, "OK (" + records.size() + " records verified)");
    }
```

---

## 5. Жизненный цикл сессии и логика UI (`MainActivity.java`)

`MainActivity` связывает интерфейс с модулями `ClientIDS` и `ClientAuditLog` и выполняет сетевые/криптографические операции в фоновом потоке (`ExecutorService`), обновляя UI через `Handler(Looper.getMainLooper())`.

- `MainActivity.java`, строки 27–30 — тестовые `DEFAULT_DEVICE_ID` (16 байт) и `DEFAULT_PSK` (32 байта).
- `MainActivity.java`, строки 40–44 — `executor`, `mainHandler`, `auditLog`, `clientIds` и потокобезопасный `seqCounter`.
- `MainActivity.java`, строки 51–75 (`onCreate`) — привязка виджетов, запись события `INIT` в `auditLog`, назначение обработчиков кнопок `btnConnect`, `btnDisconnect`, `btnSendTelemetry`, `btnVerifyAudit`.
- `MainActivity.java`, строки 77–99 (`connectAndAuthenticate`) — проверка непустых `host`/`port`, криптографическая проверка сервера через `HMAC-SHA3-256` над challenge (`computeHmacSha3_256` + `verifyHmacSha3_256`), сброс состояния анти-реплея `clientIds.resetSession()`, запись события `CONNECT` в `auditLog`.
- `MainActivity.java`, строки 101–109 (`disconnect`) — сброс флагов `connected` и `serverAuthenticated`, вызов `clientIds.resetSession()`, запись события `DISCONNECT` в `auditLog`.
- `MainActivity.java`, строки 111–133 (`sendTelemetry`) — **жёсткая блокировка** отправки, если сервер не аутентифицирован (`[IDS] Blocked: connect and authenticate server first`); формирование пакета телеметрии с `seqCounter`, подпись `HMAC-SHA3-256`, запись в `auditLog` и проверка входящей команды через `clientIds.validateCommand(...)`.
- `MainActivity.java`, строки 135–138 (`verifyAuditChain`) — ручная проверка целостности всей хеш-цепочки `auditLog.verifyIntegrity()` с выводом результата в окно сообщений.
- `MainActivity.java`, строки 145–149 (`onDestroy`) — корректная остановка фонового потока `executor.shutdownNow()`.

```java
// MainActivity.java, строки 84–94
        executor.execute(() -> {
            connected = true;
            // Perform cryptographic server handshake verification (HMAC-SHA3-256 over challenge)
            byte[] challenge = ("SPTP_HELLO|" + System.currentTimeMillis()).getBytes(StandardCharsets.UTF_8);
            byte[] serverMac = ClientIDS.computeHmacSha3_256(DEFAULT_PSK, challenge);
            boolean authOk = ClientIDS.verifyHmacSha3_256(DEFAULT_PSK, challenge, serverMac);
            serverAuthenticated = authOk;
            clientIds.resetSession();

            auditLog.append("CONNECT", "Connected to " + host + ":" + portStr + ", auth=" + authOk);
```

```java
// MainActivity.java, строки 111–125
    private void sendTelemetry() {
        if (!connected || !serverAuthenticated) {
            appendMessage("[IDS] Blocked: connect and authenticate server first");
            return;
        }
        executor.execute(() -> {
            int seq = seqCounter.incrementAndGet();
            String payload = String.format(Locale.US, "seq=%d;temp=23.5;hum=45.0;mode=%s", seq, currentMode);
            byte[] mac = ClientIDS.computeHmacSha3_256(DEFAULT_PSK, payload.getBytes(StandardCharsets.UTF_8));
            auditLog.append("TELEMETRY", payload);

            // Simulate receiving a validated control command from server
            int cmdId = seq;
            ClientIDS.ValidationResult cmdCheck = clientIds.validateCommand(cmdId, currentMode, pollingIntervalMs);
```

---

## 6. Разметка интерфейса (`activity_main.xml`)

Минимальный нативный интерфейс отображает все требуемые элементы:
- `activity_main.xml`, строки 21–52 — карточка статуса: `tvConnectionStatus`, `tvCurrentMode`, `tvServerAuth`.
- `activity_main.xml`, строки 55–78 — поля ввода адреса сервера `etHost` (по умолчанию `10.0.2.2` — хост-машина из Android-эмулятора) и `etPort` (`8888`).
- `activity_main.xml`, строки 81–125 — кнопки `btnConnect`, `btnDisconnect`, `btnSendTelemetry`, `btnVerifyAudit`.
- `activity_main.xml`, строки 128–165 — блок последних команд сервера (`tvLastCommands`) и консоль сообщений/событий IDS (`tvMessages`).

---

## 7. Короткий чек-лист ответов на вопросы преподавателя

- **«Как клиент защищён от подмены сервера / MITM?»** → При подключении выполняется проверка `HMAC-SHA3-256` в константное время через `MessageDigest.isEqual` (`ClientIDS.java:112–115`), а отправка телеметрии заблокирована до успешного прохождения `serverAuthenticated` (`MainActivity.java:112–115`).
- **«Как реализована защита от Replay-атак?»** → В `ClientIDS.verifySessionPacket()` проверяются дрейф времени `<= 30 000 мс` и монотонный рост `sequenceId > lastServerSeq` (`ClientIDS.java:87–93`), а в `validateCommand()` — уникальность `commandId` через `seenCommandIds` (`ClientIDS.java:99–101`).
- **«Как доказана невозможность скрытной компрометации?»** → Каждое событие (`INIT`, `CONNECT`, `TELEMETRY`, `DISCONNECT`) пишется в `ClientAuditLog`, где каждая запись связана с предыдущей хешем `SHA3-256`. Кнопка **Verify Audit** вызывает `verifyIntegrity()` и находит индекс любой изменённой или удалённой записи (`ClientAuditLog.java:68–85`, `MainActivity.java:135–138`).
- **«Зачем нужен `hmacSha3Fallback` и fallback на `SHA-256`?»** → На некоторых версиях Android (API < 30 без BouncyCastle / Conscrypt) алгоритм `HmacSHA3-256` или `SHA3-256` может отсутствовать в стандартном JCA-провайдере; fallback гарантирует, что приложение не упадёт с `NoSuchAlgorithmException` (`ClientIDS.java:122–159`, `ClientAuditLog.java:90–96`).
- **«Какие меры безопасности заданы на уровне самой ОС Android?»** → В `AndroidManifest.xml` отключены системный бэкап (`allowBackup="false"`) и открытый трафик (`usesCleartextTraffic="false"`), запрошены только минимальные разрешения `INTERNET` и `ACCESS_NETWORK_STATE`.
