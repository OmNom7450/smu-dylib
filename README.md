# SMULocalMock

Личная офлайн-заглушка серверов для закрытой игры (сохранение abandonware).
Внутри приложения поднимает HTTP-сервер на `127.0.0.1:8080` и перенаправляет на него
запросы к `*.gameloft.com`. Слушает только loopback, наружу ничего не открывает.

## Сборка
Push в GitHub → вкладка Actions → артефакт `SMULocalMock-dylib`.
Локально на Mac: `make` → `build/SMULocalMock.dylib`.

## Куда класть файлы (внутри распакованного IPA)
    Payload/SpiderMan.app/
        smu_server/            <- можно и прямо в корень .app, поддерживаются оба варианта
            start.json
            special_missions.json
            shop_catalog.json
            events.json
            levels_2099_1.dat
            levels_2099_2.dat
            levels_2099_3.dat
            levels_symbiote.dat
            strings_2099.dat
            strings_symbiote.dat
            smu_mock.json      (необязательно, см. smu_mock.json.example)
    Затем в Sideloadly: Advanced Options → Inject dylibs → SMULocalMock.dylib.

## Отладка
Каждый запрос пишется в `Documents/smu_mock.log` приложения (через Файлы, если включён
UIFileSharingEnabled, либо через консоль устройства). Строки `UNMAPPED` — пути, которых
роутер не знает: добавьте их в `routes` в `smu_mock.json`.

## Известные ограничения
* Настоящие пути клиента неизвестны (в JSON их нет), роутинг идёт по ключевым словам.
* Формат ответа-заглушки `GenericXPlayer_v1.php` — предположение.
* Если игра ходит по HTTPS через собственный стек (OpenSSL/curl) с проверкой сертификата,
  без TLS-листенера не получится. Он включается, только если в бандле есть `pocket.p12` и
  в `smu_mock.json` задан `p12_password`.
