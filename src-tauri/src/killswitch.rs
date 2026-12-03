//! Kill-switch: пока туннель поднят, весь трафик вне туннеля блокируется на уровне ОС;
//! при обрыве туннеля блокировка остаётся, пока пользователь не отключится или не снимет её вручную.
//!   macOS   — pf (pfctl), правила загружаются целиком и восстанавливаются из /etc/pf.conf
//!   Windows — Брандмауэр Windows: политика «блокировать исходящие» + разрешающие правила
//! Это best-effort на уровне штатных брандмауэров, а не собственный WFP-драйвер.

use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::json;
use std::{net::IpAddr, path::PathBuf};

fn marker() -> PathBuf {
    util::state_dir().join("ks.json")
}
pub fn active() -> bool {
    marker().exists()
}

/// IP-адреса серверов (разрешаются ДО подключения, чтобы не зависеть от DNS туннеля).
pub async fn resolve(eps: &[String]) -> Vec<IpAddr> {
    let mut out = vec![];
    for ep in eps {
        let host = ep.rsplit_once(':').map(|(h, _)| h).unwrap_or(ep).trim_matches(|c| c == '[' || c == ']').to_string();
        if let Ok(a) = host.parse::<IpAddr>() {
            out.push(a);
        } else if let Ok(it) = tokio::net::lookup_host((host.as_str(), 0)).await {
            out.extend(it.map(|s| s.ip()));
        }
    }
    out.sort();
    out.dedup();
    out
}

pub async fn engage(ips: &[IpAddr], tun: Option<&str>, lan: bool) -> Result<()> {
    if ips.is_empty() {
        bail!("не удалось определить IP сервера (без него туннель нельзя оставить в kill-switch)");
    }
    if cfg!(target_os = "macos") {
        mac_engage(ips, tun, lan).await
    } else if cfg!(windows) {
        win_engage(ips, tun, lan).await
    } else {
        bail!("kill-switch поддерживается на Windows и macOS")
    }
}

pub async fn release() -> Result<()> {
    if cfg!(target_os = "macos") {
        mac_release().await
    } else if cfg!(windows) {
        win_release().await
    } else {
        let _ = std::fs::remove_file(marker());
        Ok(())
    }
}

// ───────────── macOS ─────────────
async fn mac_engage(ips: &[IpAddr], tun: Option<&str>, lan: bool) -> Result<()> {
    let tun = tun.ok_or_else(|| anyhow!("неизвестен интерфейс туннеля"))?;
    if tun.is_empty() || !tun.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("недопустимое имя интерфейса `{tun}`");
    }
    let mut r = String::from("set block-policy drop\nset skip on lo0\nblock drop all\n");
    r += &format!("pass quick on {tun} all\n");
    for ip in ips {
        r += &format!("pass out quick to {ip}\n");
    }
    r += "pass out quick proto udp from any port 68 to any port 67\npass in quick proto udp from any port 67 to any port 68\n";
    if lan {
        let n = "{ 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 fe80::/10 ff02::/16 }";
        r += &format!("pass out quick to {n}\npass in quick from {n}\n");
    }
    let path = util::runtime_dir()?.join("ks.pf.conf");
    util::write_secret(&path, &r)?;

    // включаем pf (счётчик ссылок через токен), затем загружаем правила
    let o = util::cmd("pfctl").arg("-E").output().await.context("запуск pfctl")?;
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    let token = err.lines().find_map(|l| l.split("Token :").nth(1)).map(|t| t.trim().to_string());
    if let Err(e) = util::run_checked("pfctl", &["-f", &path.to_string_lossy()]).await {
        if let Some(t) = &token {
            let _ = util::run_checked("pfctl", &["-X", t]).await;
        }
        return Err(e);
    }
    std::fs::write(marker(), json!({ "os": "macos", "token": token }).to_string())?;
    Ok(())
}

async fn mac_release() -> Result<()> {
    let token = std::fs::read_to_string(marker())
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v["token"].as_str().map(String::from));
    let _ = util::run_checked("pfctl", &["-f", "/etc/pf.conf"]).await;
    match token {
        Some(t) => {
            let _ = util::run_checked("pfctl", &["-X", &t]).await;
        }
        None => {
            let _ = util::run_checked("pfctl", &["-d"]).await;
        }
    }
    let _ = std::fs::remove_file(marker());
    Ok(())
}

// ───────────── Windows ─────────────
async fn ps(script: &str) -> Result<String> {
    util::output("powershell", &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]).await
}
fn names(s: &str) -> Vec<String> {
    s.trim().split('|').filter(|x| !x.is_empty()).map(String::from).collect()
}
fn ql(v: &[String]) -> String {
    v.iter().map(|s| format!("'{s}'")).collect::<Vec<_>>().join(",")
}
fn safe_alias(s: &str) -> bool {
    s.chars().all(|c| c.is_alphanumeric() || " _-.()".contains(c))
}

async fn win_engage(ips: &[IpAddr], tun: Option<&str>, lan: bool) -> Result<()> {
    let all = names(&ps("(Get-NetAdapter | Select-Object -ExpandProperty Name) -join '|'").await?);
    let mut tuns: Vec<String> = match tun {
        Some(t) if all.iter().any(|n| n == t) => vec![t.to_string()],
        _ => vec![],
    };
    if tuns.is_empty() {
        // OpenVPN и др.: ищем виртуальные адаптеры туннелей
        tuns = names(
            &ps("(Get-NetAdapter | Where-Object { $_.InterfaceDescription -match 'Wintun|TAP|OpenVPN|WireGuard|Amnezia|Data Channel' } | Select-Object -ExpandProperty Name) -join '|'").await?,
        );
    }
    if tuns.is_empty() {
        bail!("не найден сетевой адаптер туннеля");
    }
    if tuns.iter().any(|n| !safe_alias(n)) {
        bail!("имя адаптера туннеля содержит недопустимые символы");
    }
    let others: Vec<String> = all.iter().filter(|n| !tuns.contains(n) && safe_alias(n)).cloned().collect();
    let ipl = ips.iter().map(|i| format!("'{i}'")).collect::<Vec<_>>().join(",");

    // маркер — до изменения правил, чтобы release() вычистил и частично применённое
    std::fs::write(marker(), json!({ "os": "windows" }).to_string())?;

    let mut s = String::from("$ErrorActionPreference='Stop';$g='vpnmux-ks';Remove-NetFirewallRule -Group $g -ErrorAction SilentlyContinue;");
    s += &format!("New-NetFirewallRule -DisplayName 'vpnmux-ks tunnel' -Group $g -Direction Outbound -Action Allow -InterfaceAlias {} | Out-Null;", ql(&tuns));
    s += &format!("New-NetFirewallRule -DisplayName 'vpnmux-ks server' -Group $g -Direction Outbound -Action Allow -RemoteAddress {ipl} | Out-Null;");
    s += "New-NetFirewallRule -DisplayName 'vpnmux-ks loopback' -Group $g -Direction Outbound -Action Allow -RemoteAddress 127.0.0.0/8,::1 | Out-Null;";
    s += "New-NetFirewallRule -DisplayName 'vpnmux-ks dhcp' -Group $g -Direction Outbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 | Out-Null;";
    if lan {
        s += "New-NetFirewallRule -DisplayName 'vpnmux-ks lan' -Group $g -Direction Outbound -Action Allow -RemoteAddress LocalSubnet | Out-Null;";
    }
    if !others.is_empty() {
        // штатные разрешающие правила Windows пропускают DNS — блокируем его вне туннеля (Block приоритетнее Allow)
        let o = ql(&others);
        for p in ["UDP", "TCP"] {
            s += &format!("New-NetFirewallRule -DisplayName 'vpnmux-ks dns {p}' -Group $g -Direction Outbound -Action Block -InterfaceAlias {o} -Protocol {p} -RemotePort 53,853 | Out-Null;");
        }
    }
    s += "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound | Out-Null";
    ps(&s).await.context("настройка брандмауэра Windows")?;
    Ok(())
}

async fn win_release() -> Result<()> {
    let _ = ps("Remove-NetFirewallRule -Group 'vpnmux-ks' -ErrorAction SilentlyContinue; netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound | Out-Null").await;
    let _ = std::fs::remove_file(marker());
    Ok(())
}
