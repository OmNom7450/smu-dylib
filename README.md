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

## Что умеет (версия 2)
* Eve/Gaia: ответы на `/config/<id>/datacenters`, `.../datacenters/<dc>/urls`, `locate` (формат взят из
  описания офлайн-сервера другой игры Gameloft, для этой игры не проверен).
* TLS-листенер с самоподписанным сертификатом `smu_tls.p12` (пароль `smu`) -> положить в `smu_server/`.
* Профиль игрока на устройстве: `Documents/smu_profile.json`, стартовый баланс из `start.json`.
* Покупки: если в запросе (путь/query/тело) есть ID из `shop_catalog.json`, цена списывается из нужной
  валюты (`cash`, `coins`, `keys`). Формат запроса/ответа игры пока угадан.
* `start.json` отдаётся с актуальным балансом. Отладка: `/__smu/profile`.
* Слушающие сокеты переоткрываются после ухода приложения в фон.
* Подробный лог: Documents/smu_mock.log (DIAG-строки показывают все хосты и подключения игры).

## Известные ограничения
* Настоящие пути клиента неизвестны (в JSON их нет), роутинг идёт по ключевым словам.
* Формат ответа-заглушки `GenericXPlayer_v1.php` — предположение.
* Если игра ходит по HTTPS через собственный стек (OpenSSL/curl) с проверкой сертификата,
  без TLS-листенера не получится. Он включается, только если в бандле есть `pocket.p12` и
  в `smu_mock.json` задан `p12_password`.
