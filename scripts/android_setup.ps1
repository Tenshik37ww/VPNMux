# Однократная подготовка репозитория для сборки Android-версии (PowerShell, из корня репозитория).
$ErrorActionPreference = "Stop"
git submodule add https://github.com/heiher/hev-socks5-tunnel android/app/src/main/jni/hev-socks5-tunnel
git submodule update --init --recursive
python scripts\fetch_android_engines.py
Write-Host "Готово. Откройте папку android\ в Android Studio (Sync -> Build -> Build APK)."
