# Лабораторная работа 4 (Часть 2): Защищённый Android-клиент для протокола SPTP

Клиентская часть системы мониторинга IoT для **Android (Java / Gradle / Material 3)**, взаимодействующая с сервером `tasks/task_3` по бинарному протоколу **SPTP (Secure Protocol for Telemetry & Protection)** с аутентификацией сервера **HMAC-SHA3-256**, клиентским модулем IDS/IPS и локальной хеш-цепочкой аудита **SHA3-256**.

## Структура проекта

```text
tasks/task_4/
├── android/                                   # Нативный Android-проект (Gradle, Java)
│   ├── settings.gradle
│   ├── build.gradle
│   ├── gradle.properties
│   └── app/
│       ├── build.gradle
│       └── src/main/
│           ├── AndroidManifest.xml
│           ├── res/
│           │   ├── layout/activity_main.xml   # UI: статус, режим, команды, журнал IDS
│           │   └── values/strings.xml
│           └── java/ru/cybersecurity/sptpclient/
│               ├── MainActivity.java          # Экран Android-приложения
│               └── security/
│                   ├── ClientAuditLog.java    # Tamper-Evident хеш-цепочка аудита (SHA3-256)
│                   └── ClientIDS.java         # Клиентский IDS/IPS (HMAC-SHA3-256, Anti-Replay)
├── client_app.py                              # Python CLI-клиент для E2E-тестирования с task_3
├── TASK.md                                    # Условие работы
├── DEFENSE.md                                 # Описание механизмов защиты и сохранения доверия
├── PROMPTS.md                                 # Журнал промптов
├── README.md                                  # Документация и запуск
├── src/                                       # Эталонная Python-реализация протокола SPTP
└── tests/                                     # Автотесты (unit + E2E)
```

## Открытие и сборка Android-приложения

1. Открыть папку `tasks/task_4/android` в **Android Studio**.
2. Дождаться синхронизации Gradle (используется AGP 8.7.3, `compileSdk 34`, `minSdk 26`, Java 17).
3. Запустить на эмуляторе (для подключения к локальному серверу на хосте используйте адрес `10.0.2.2:8888`) или на физическом устройстве.

## Запуск Python CLI-клиента и тестов

```bash
python tasks/task_4/client_app.py --host 127.0.0.1 --port 8888 --cli --count 5
pytest tasks/task_4/tests -v
```
