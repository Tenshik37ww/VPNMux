#!/usr/bin/env python3
"""Скачивает движки для Android (Xray, Hysteria) и кладёт их в jniLibs как lib*.so.

  python scripts/fetch_android_engines.py            # по android/engines.lock.json (если есть), иначе — последние релизы
  python scripts/fetch_android_engines.py --refresh  # заново взять последние релизы и обновить lock

Движки запускаются приложением как исполняемые файлы из nativeLibraryDir, поэтому называются lib*.so.
Lock-файл (url + sha256) стоит закоммитить: тогда сборки воспроизводимы, а подмена файла будет замечена.
Хэш Hysteria сверяется с hashes.txt издателя; для Xray хэш фиксируется «в момент закрепления» — сверьте с релизом вручную.
"""
import hashlib, io, json, pathlib, re, sys, urllib.request, zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent / "android"
LOCK = ROOT / "engines.lock.json"
OUT = ROOT / "app/src/main/jniLibs/arm64-v8a"
REFRESH = "--refresh" in sys.argv

ENGINES = {
    "xray": {"out": "libxray.so", "github": ("XTLS/Xray-core", r"Xray-android-arm64-v8a\.zip"), "member": "xray"},
    "hysteria": {
        "out": "libhysteria.so",
        "url": "https://download.hysteria.network/app/latest/hysteria-android-arm64",
        "hashes": "https://download.hysteria.network/app/latest/hashes.txt",
        "hash_name": "hysteria-android-arm64",
    },
}

def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "vpnmux-fetch"})
    return urllib.request.urlopen(req, timeout=300).read()

def publisher_hash(e):
    try:
        for line in get(e["hashes"]).decode().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-1].lstrip("*").rsplit("/", 1)[-1] == e["hash_name"]:
                return parts[0].lower()
    except Exception as ex:
        print(f"  (hashes.txt недоступен: {ex})")
    return None

lock = json.loads(LOCK.read_text()) if LOCK.exists() else {}
OUT.mkdir(parents=True, exist_ok=True)
for name, e in ENGINES.items():
    ent = lock.get(name)
    want = None
    if ent and not REFRESH:
        url, want = ent["url"], ent["sha256"]
    elif "github" in e:
        repo, rx = e["github"]
        rel = json.loads(get(f"https://api.github.com/repos/{repo}/releases/latest"))
        a = next((a for a in rel["assets"] if re.fullmatch(rx, a["name"])), None)
        if not a:
            sys.exit(f"{name}: в {repo} {rel['tag_name']} нет файла {rx}")
        url = a["browser_download_url"]
    else:
        url = e["url"]
        want = publisher_hash(e)
    print(f"{name}: {url}")
    data = get(url)
    got = hashlib.sha256(data).hexdigest()
    if want and got != want:
        sys.exit(f"{name}: контрольная сумма не совпала (ожидалось {want}, получено {got}) — прервано")
    if not want:
        print(f"  ВНИМАНИЕ: хэш {got} зафиксирован без сверки с издателем — проверьте его вручную")
    if "member" in e:
        z = zipfile.ZipFile(io.BytesIO(data))
        m = next((n for n in z.namelist() if n.rsplit("/", 1)[-1] == e["member"]), None)
        if not m:
            sys.exit(f"{name}: в архиве нет файла {e['member']}")
        data = z.read(m)
    (OUT / e["out"]).write_bytes(data)
    lock[name] = {"url": url, "sha256": got}
    print(f"  -> {OUT / e['out']} ({len(data) // 1024} КБ)")
LOCK.write_text(json.dumps(lock, indent=1) + "\n")
