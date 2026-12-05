# vpnmux для Android

Тот же интерфейс (`ui/index.html`, подключается как assets), внутри — WebView и мост `AndroidBridge` с теми же командами, что у десктопной версии.

| Протокол | Как работает на Android |
|---|---|
| AmneziaWG 1.x / 2.0 / 3.x | библиотека amneziawg-android (свой VpnService); конфиг строится из профиля |
| VLESS (tcp, ws, grpc, http, httpupgrade, **xhttp, kcp**, Reality/TLS) | Xray (`libxray.so`) с локальным SOCKS5 → hev-socks5-tunnel → TUN от `VpnService` |
| Hysteria2 | Hysteria (`libhysteria.so`) в режиме SOCKS5 → то же |
| OpenVPN | не поддерживается |

Движки запускаются как процессы из `nativeLibraryDir` (Android не разрешает исполнять файлы из каталога данных).
Зацикливания нет: само приложение (а с ним и движки) исключено из VPN через `addDisallowedApplication`.
Kill-switch — системный: «Постоянный VPN» + «Блокировать соединения без VPN» (кнопка в настройках открывает нужный экран).

## Сборка (Windows)
1. Установите Android Studio (SDK Platform 35, NDK 27.2, Build-Tools 35), Git и Python.
2. В корне репозитория, один раз: `powershell -File scripts\android_setup.ps1`
   (добавляет подмодуль hev-socks5-tunnel и скачивает движки в `jniLibs`; закоммитьте `android/engines.lock.json` и `.gitmodules`).
3. Откройте папку `android/` в Android Studio → Sync → **Build → Build APK(s)**.
   Либо без студии: закоммитьте и запустите workflow **android** (собирает на Linux, APK в Artifacts).
4. Установка: включите «Установка из неизвестных источников» и поставьте APK (или `adb install app-release.apk`).
   При первом подключении Android покажет системный диалог VPN.

Ссылки `vless://`, `hysteria2://`, `hy2://` открываются прямо в приложении; подписки (`https://…`) вставляются в «Добавить».

## Что НЕ проверено (код написан без сборки и запуска на устройстве)
- Kotlin-код не компилировался, на телефоне не запускался.
- AmneziaWG: CI собирает **официальный модуль tunnel** (последний релиз amnezia-vpn/amneziawg-android) в AAR. Maven-библиотека `com.zaneschepke:amneziawg-android` заархивирована (июнь 2026) и годится только как запасной вариант для локальной сборки; **понимает ли её парсер ключи 3.x
  (HeaderProtectionKey и др.), не проверено**. Если импорт 3.x падает — соберите официальный модуль:
  `git submodule add https://github.com/amnezia-vpn/amneziawg-android android/third_party/amneziawg-android`, переключитесь на тег
  `v3.1.20260814` и собирайте с `-PawgSource=official` (нужны Linux/macOS или WSL: там собирается Go-часть). Имена классов
  `org.amnezia.awg.*` предполагаются по аналогии с wireguard-android.
- hev-socks5-tunnel: JNI-сигнатуры (`TProxyStartService(String,int): Boolean`) соответствуют текущей ветке; при другой версии
  подмодуля замените возвращаемый тип в `TProxyService.kt`.
- Имена файлов Xray (`Xray-android-arm64-v8a.zip`) и Hysteria (`hysteria-android-arm64`, `hashes.txt`) — по документации;
  скрипт остановится, если файла нет. Собирается только arm64-v8a.
- Запуск бинарников из `nativeLibraryDir` работает на штатных прошивках; некоторые оболочки с агрессивной экономией батареи
  могут убивать сервис — добавьте приложение в исключения.
- Профили лежат в приватном каталоге приложения без дополнительного шифрования; `allowBackup=false`.
