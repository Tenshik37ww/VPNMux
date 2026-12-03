#!/bin/sh
# Однократная подготовка репозитория для сборки Android-версии (запускать из корня репозитория).
set -e
git submodule add https://github.com/heiher/hev-socks5-tunnel android/app/src/main/jni/hev-socks5-tunnel || true
git submodule update --init --recursive
python3 scripts/fetch_android_engines.py
echo "Готово. Откройте папку android/ в Android Studio (Sync → Build → Build APK)."
