# vpnmux — VPN-клиент (Windows / macOS) на Rust + Tauri

Hysteria2, AmneziaWG 1.x, AmneziaWG 2.0, OpenVPN в одном приложении: точечный 3D-глобус с локацией сервера,
меню выбора протокола, импорт `.conf` (AWG 1/2), `.ovpn` и ссылок `hysteria2://`, настройка внешнего вида.

## Сборка
```bash
cargo install tauri-cli --version "^2" --locked
python scripts/pin_components.py     # закрепить версии/хэши загружаемых компонентов
cargo tauri build                    # NSIS-установщик (Windows) / .app + .dmg (macOS)
cargo tauri dev                      # разработка (на Windows запускать из консоли администратора)
```
CI: `.github/workflows/build.yml` (Windows, macOS arm64/x64). До первой сборки замените `Tenshik37ww/VPNMux`
в `src-tauri/components.json` и один раз запустите workflow `components` (собирает amneziawg-go и awg для macOS).
`ui/index.html` открывается и в обычном браузере в демо-режиме (туннель симулируется).

## Как это работает
- Один бинарник, два режима. Обычный запуск — окно. `vpnmux-app --core …` — безоконное **ядро туннеля**, которое
  поднимается с правами администратора: Windows — манифест `requireAdministrator` (UAC при старте приложения),
  macOS — системный запрос пароля (`osascript … with administrator privileges`) при подключении, Linux — `pkexec`.
- Ядро пишет состояние в `state.json` (Windows `%ProgramData%\vpnmux\run`, macOS `/Library/Application Support/vpnmux/run`),
  GUI его читает; остановка — через stop-файл. Закрытие приложения останавливает туннель.
- **Автозагрузка компонентов** (`components.rs` + `components.json`): при первом подключении ядро скачивает нужное,
  **проверяет SHA-256** и только потом ставит/запускает. Всё хранится в каталоге, доступном только администратору.

| Протокол | Windows | macOS |
|---|---|---|
| Hysteria2 | `hysteria` (+ `wintun.dll`), TUN-режим | `hysteria`, TUN-режим |
| AmneziaWG 1.x/2.0 | MSI клиента AmneziaWG → `amneziawg.exe /installtunnelservice` | `amneziawg-go` + `awg setconf` + `ifconfig/route/networksetup` (своя реализация) |
| VLESS | `sing-box` (+ `wintun.dll`), TUN-режим: Reality, TLS, ws/grpc/http/httpupgrade | `sing-box`, TUN-режим |
| OpenVPN | MSI OpenVPN (с драйвером), тихая установка | `brew install openvpn` (готовых бинарников нет) |

Геолокация: IP сервера определяется один раз при сохранении профиля через `ipwho.is` (HTTPS); ваша позиция — при запуске.

## Что НЕ проверено (код написан без сборки и запуска)
- Rust-часть не компилировалась (в среде разработки не было cargo): ожидайте мелкие правки при первой сборке.
- UI проверен в Chromium (логика импорта, фильтр протоколов, цикл подключения, глобус).
- Имена ассетов и версии в `components.json` (MSI AmneziaWG, OpenVPN 2.6.14-I001, wintun 0.14.1) нужно сверить
  с реальными релизами; `pin_components.py` падает, если ассет не найден. Хэш wintun вписан по памяти — сверьте с wintun.net.
- Имя службы `AmneziaWGTunnel$<имя>` и ключи `/installtunnelservice` взяты по аналогии с wireguard-windows.
- Для публикации нужны подпись кода (Windows SmartScreen) и подпись + нотаризация (macOS Gatekeeper).
- Kill-switch и защита от утечки DNS на Windows не реализованы; на macOS DNS меняется на время сессии.

## Трей и kill-switch
- **Трей.** Закрытие и сворачивание окна прячут его в трей; туннель продолжает работать. Левый клик по иконке — открыть,
  меню — «Открыть / Отключить / Выход». Подсказка иконки показывает состояние. «Выход» останавливает туннель.
- **Kill-switch** (Настройки → Безопасность, включается при следующем подключении). Блокировка включается сразу после
  установки туннеля; адреса серверов определяются заранее. Если туннель оборвался или ядро упало, сеть **остаётся
  заблокированной** — это и есть смысл kill-switch. Выход: «Отключить» или кнопка «Разблокировать сеть»
  (`vpnmux-app --ks-off` с правами администратора).
  - macOS: правила pf (`pfctl`), при снятии восстанавливается `/etc/pf.conf`.
  - Windows: Брандмауэр Windows — политика «блокировать исходящие» + разрешающие правила для адаптера туннеля, серверов,
    DHCP и loopback; DNS (53/853) блокируется на остальных адаптерах. Правила помечены группой `vpnmux-ks`.
  - Linux не поддержан.
- Ограничения: на Windows это best-effort поверх штатного брандмауэра (не собственный WFP-драйвер), политика после снятия
  возвращается к `blockinbound,allowoutbound` независимо от прежних настроек; блокировка и политика на Windows переживают
  перезагрузку — после неё в приложении появится «Разблокировать сеть». Автопереподключения нет.
- На macOS имя TUN-интерфейса Hysteria теперь выбирается автоматически (`utunN`) — прежнее `hy2tun` на macOS не подходило.

## Импорт ссылок и VLESS
- В «Добавить» формат определяется по содержимому, поэтому вкладка не важна: `[Interface]…` (AmneziaWG), `hysteria2://` / `hy2://`,
  `vless://`, `remote …` (OpenVPN). Ссылок можно вставить сразу несколько, по одной в строке.
- Hysteria2: поддерживаются `sni`, `insecure`, `obfs=salamander` + `obfs-password`, `pinSHA256`, `mport` (диапазон портов).
- VLESS (sing-box): `security=none|tls|reality`, `flow`, `fp`, `pbk`, `sid`, `sni`, `alpn`, транспорты tcp/ws/grpc/http/httpupgrade.
  Транспорт `xhttp` (splithttp) sing-box не поддерживает.
- MSI (AmneziaWG, OpenVPN) ставится только если ещё не установлен — повторная установка поверх работающей службы давала ошибку 1602.
  Журнал установки: `%ProgramData%\vpnmux\components\<имя>\msi.log`.

## Подписки и Xray
- Ссылка-подписка (`https://…/api/sub/…`) вставляется в то же окно «Добавить»: приложение скачивает список (base64 или обычный текст)
  и импортирует все `vless://`, `hysteria2://`, `hy2://`; остальное (vmess, trojan, ss) пропускается с уведомлением.
  Форматы JSON/Clash не поддерживаются. Скачивание идёт напрямую, не через туннель. Автообновления подписки нет — вставьте ссылку заново.
- VLESS с транспортами **xhttp** и **kcp** запускается через Xray-core (sing-box их не умеет). В режиме TUN: система → sing-box (TUN) → SOCKS на
  127.0.0.1 (с паролем) → Xray → сервер; процесс Xray исключён из туннеля, чтобы не было петли. В режиме SOCKS5 работает один Xray.
- Параметры `mode`, `extra` (xmux и др.), `mtu`, `tti`, `fm` (finalmask), `spx` берутся из ссылки как есть. Конфиг finalmask для mKCP передан
  в Xray «как в ссылке» — это не проверено на реальном сервере.
