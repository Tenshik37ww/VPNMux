//! VLESS. Два движка:
//!   • sing-box — tcp/ws/grpc/http/httpupgrade, Reality/TLS; TUN встроен;
//!   • Xray-core — транспорты xhttp и kcp (sing-box их не умеет). В режиме TUN связка:
//!     системный трафик → sing-box (TUN) → SOCKS 127.0.0.1 (с паролем) → Xray → сервер.

use super::{hysteria2::free_utun, Tunnel};
use crate::{
    components,
    config::{Hy2Mode, VlessCfg},
    util,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::process::Child;

pub struct Vless {
    cfg: VlessCfg,
    child: Option<Child>, // sing-box
    xray: Option<Child>,
    files: Vec<PathBuf>,
    iface: Option<String>,
}

impl Vless {
    pub fn new(cfg: VlessCfg) -> Self {
        Self { cfg, child: None, xray: None, files: vec![], iface: None }
    }

    fn uses_xray(&self) -> bool {
        matches!(self.cfg.transport.as_str(), "xhttp" | "kcp")
    }
    fn sni(&self) -> String {
        self.cfg.sni.clone().or_else(|| self.cfg.host.clone()).unwrap_or_else(|| self.cfg.server.clone())
    }
    fn json_of(s: &Option<String>) -> Option<Value> {
        s.as_deref().and_then(|t| serde_json::from_str(t).ok())
    }

    // ───────── sing-box ─────────
    fn sb_vless(&self) -> Value {
        let c = &self.cfg;
        let mut ob = json!({
            "type": "vless", "tag": "proxy",
            "server": c.server, "server_port": c.port, "uuid": c.uuid, "packet_encoding": "xudp"
        });
        if let Some(f) = c.flow.as_ref().filter(|f| !f.is_empty()) {
            ob["flow"] = json!(f);
        }
        if c.security != "none" {
            let mut tls = json!({ "enabled": true, "server_name": self.sni() });
            if c.insecure {
                tls["insecure"] = json!(true);
            }
            if !c.alpn.is_empty() {
                tls["alpn"] = json!(c.alpn);
            }
            let fp = c.fingerprint.clone().or_else(|| if c.security == "reality" { Some("chrome".into()) } else { None });
            if let Some(fp) = fp.filter(|f| !f.is_empty()) {
                tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
            }
            if c.security == "reality" {
                tls["reality"] = json!({
                    "enabled": true, "public_key": c.public_key,
                    "short_id": c.short_id.clone().unwrap_or_default()
                });
            }
            ob["tls"] = tls;
        }
        let path = c.path.clone().unwrap_or_else(|| "/".into());
        match c.transport.as_str() {
            "ws" => {
                let mut t = json!({ "type": "ws", "path": path });
                if let Some(h) = &c.host {
                    t["headers"] = json!({ "Host": h });
                }
                ob["transport"] = t;
            }
            "grpc" => {
                ob["transport"] = json!({ "type": "grpc", "service_name": c.service_name.clone().unwrap_or_default() });
            }
            "http" => {
                let mut t = json!({ "type": "http", "path": path });
                if let Some(h) = &c.host {
                    t["host"] = json!([h]);
                }
                ob["transport"] = t;
            }
            "httpupgrade" => {
                let mut t = json!({ "type": "httpupgrade", "path": path });
                if let Some(h) = &c.host {
                    t["host"] = json!(h);
                }
                ob["transport"] = t;
            }
            _ => {}
        }
        ob
    }

    fn sb_config(&self, tun: &str, ob: Value, exclude: &[String]) -> Value {
        let c = &self.cfg;
        let inbound = match c.mode {
            Hy2Mode::Tun => {
                let mut t = json!({
                    "type": "tun", "tag": "tun-in", "interface_name": tun,
                    "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                    "auto_route": true, "strict_route": true, "stack": "mixed", "mtu": 1400
                });
                if !exclude.is_empty() {
                    t["route_exclude_address"] = json!(exclude);
                }
                t
            }
            Hy2Mode::Socks5 => {
                let (h, p) = c.socks5_listen.rsplit_once(':').unwrap_or(("127.0.0.1", "1080"));
                json!({ "type": "mixed", "tag": "mixed-in", "listen": h, "listen_port": p.parse::<u16>().unwrap_or(1080) })
            }
        };
        let mut rules: Vec<Value> = vec![];
        if self.uses_xray() {
            // исходящие соединения самого Xray должны идти мимо туннеля (иначе петля)
            rules.push(json!({ "process_name": ["xray", "xray.exe"], "outbound": "direct" }));
        }
        rules.push(json!({ "action": "sniff" }));
        rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
        rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
        json!({
            "log": { "level": "info", "timestamp": true },
            "dns": {
                "servers": [
                    { "type": "tls", "tag": "remote", "server": "1.1.1.1", "detour": "proxy" },
                    { "type": "local", "tag": "local" }
                ],
                "final": "remote"
            },
            "inbounds": [inbound],
            "outbounds": [ob, { "type": "direct", "tag": "direct" }],
            "route": { "auto_detect_interface": true, "default_domain_resolver": "local", "rules": rules, "final": "proxy" }
        })
    }

    // ───────── Xray ─────────
    fn xray_config(&self, listen: &str, port: u16, pass: Option<&str>) -> Value {
        let c = &self.cfg;
        let mut user = json!({ "id": c.uuid, "encryption": "none" });
        if let Some(f) = c.flow.as_ref().filter(|f| !f.is_empty()) {
            user["flow"] = json!(f);
        }
        let mut ss = json!({ "network": c.transport });
        match c.transport.as_str() {
            "xhttp" => {
                let mut x = json!({ "path": c.path.clone().unwrap_or_else(|| "/".into()) });
                if let Some(h) = &c.host {
                    x["host"] = json!(h);
                }
                if let Some(m) = &c.xhttp_mode {
                    x["mode"] = json!(m);
                }
                if let Some(e) = Self::json_of(&c.extra) {
                    x["extra"] = e;
                }
                ss["xhttpSettings"] = x;
            }
            "kcp" => {
                let mut k = json!({});
                if let Some(v) = c.mtu {
                    k["mtu"] = json!(v);
                }
                if let Some(v) = c.tti {
                    k["tti"] = json!(v);
                }
                if let Some(v) = &c.seed {
                    k["seed"] = json!(v);
                }
                if let Some(h) = c.header_type.as_ref().filter(|h| h.as_str() != "none") {
                    k["header"] = json!({ "type": h });
                }
                ss["kcpSettings"] = k;
            }
            _ => {}
        }
        if let Some(fm) = Self::json_of(&c.finalmask) {
            ss["finalmask"] = fm;
        }
        match c.security.as_str() {
            "reality" => {
                ss["security"] = json!("reality");
                let mut r = json!({
                    "serverName": self.sni(),
                    "fingerprint": c.fingerprint.clone().unwrap_or_else(|| "chrome".into()),
                    "publicKey": c.public_key,
                    "shortId": c.short_id.clone().unwrap_or_default()
                });
                if let Some(s) = &c.spider_x {
                    r["spiderX"] = json!(s);
                }
                ss["realitySettings"] = r;
            }
            "tls" => {
                ss["security"] = json!("tls");
                let mut t = json!({ "serverName": self.sni() });
                if c.insecure {
                    t["allowInsecure"] = json!(true);
                }
                if let Some(fp) = &c.fingerprint {
                    t["fingerprint"] = json!(fp);
                }
                if !c.alpn.is_empty() {
                    t["alpn"] = json!(c.alpn);
                }
                ss["tlsSettings"] = t;
            }
            _ => ss["security"] = json!("none"),
        }
        let mut settings = json!({ "udp": true, "ip": "127.0.0.1" });
        if let Some(pw) = pass {
            settings["auth"] = json!("password");
            settings["accounts"] = json!([{ "user": "vpnmux", "pass": pw }]);
        }
        json!({
            "log": { "loglevel": "warning" },
            "inbounds": [{ "tag": "socks-in", "listen": listen, "port": port, "protocol": "socks", "settings": settings }],
            "outbounds": [
                { "tag": "proxy", "protocol": "vless",
                  "settings": { "vnext": [{ "address": c.server, "port": c.port, "users": [user] }] },
                  "streamSettings": ss },
                { "tag": "direct", "protocol": "freedom" }
            ]
        })
    }
}

fn free_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn rand_pw() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut s = String::new();
    for _ in 0..3 {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
        s += &format!("{:016x}", h.finish());
    }
    s
}

async fn resolve_singbox() -> Result<PathBuf> {
    let bin = components::ensure("sing-box").await?;
    #[cfg(windows)]
    {
        let dst = bin.with_file_name("wintun.dll");
        if !dst.exists() {
            // wintun.dll нужен не всем сборкам; недоступность сайта не должна блокировать запуск
            match components::ensure("wintun").await {
                Ok(dll) => {
                    std::fs::copy(&dll, &dst)?;
                }
                Err(e) => tracing::warn!("wintun.dll не получен: {e:#}; продолжаем без него"),
            }
        }
    }
    Ok(bin)
}

/// Запускает процесс и проверяет, что он не завершился сразу.
async fn launch(name: &str, bin: &Path, sub: &[&str], conf: &Path) -> Result<Child> {
    let mut child = util::cmd(bin)
        .args(sub)
        .arg(conf)
        .stdin(Stdio::null())
        .stdout(util::log_stdio())
        .stderr(util::log_stdio())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("не удалось запустить {}", bin.display()))?;
    tokio::time::sleep(Duration::from_millis(1800)).await;
    if let Some(st) = child.try_wait()? {
        bail!("{name} завершился сразу после запуска: {st}\n{}", util::log_tail(8));
    }
    Ok(child)
}

impl Tunnel for Vless {
    fn name(&self) -> &'static str {
        "VLESS"
    }

    fn iface(&self) -> Option<String> {
        self.iface.clone()
    }

    async fn up(&mut self) -> Result<()> {
        let rt = util::runtime_dir()?;
        let tun = if cfg!(target_os = "macos") { free_utun().await } else { self.cfg.tun_name.clone() };
        let tun_mode = self.cfg.mode == Hy2Mode::Tun;
        self.iface = if tun_mode { Some(tun.clone()) } else { None };

        let mut sb_out = self.sb_vless();
        let mut need_sb = tun_mode || !self.uses_xray();

        if self.uses_xray() {
            let xbin = components::ensure("xray").await?;
            let (listen, port, pass) = if tun_mode {
                ("127.0.0.1".to_string(), free_port()?, Some(rand_pw()))
            } else {
                let (h, p) = self.cfg.socks5_listen.rsplit_once(':').unwrap_or(("127.0.0.1", "1080"));
                (h.to_string(), p.parse::<u16>().unwrap_or(1080), None)
            };
            let xp = rt.join("xray.json");
            util::write_secret(&xp, &serde_json::to_string_pretty(&self.xray_config(&listen, port, pass.as_deref()))?)?;
            self.files.push(xp.clone());
            util::run_in(&xbin, &["run", "-test", "-c", &xp.to_string_lossy()], None, &[])
                .await
                .context("Xray отклонил конфигурацию")?;
            self.xray = Some(launch("xray", &xbin, &["run", "-c"], &xp).await?);
            if tun_mode {
                sb_out = json!({
                    "type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": port,
                    "version": "5", "username": "vpnmux", "password": pass.unwrap_or_default()
                });
            } else {
                need_sb = false; // в режиме SOCKS5 достаточно Xray
            }
        }

        if need_sb {
            let sbin = if self.cfg.binary == "sing-box" { resolve_singbox().await? } else { PathBuf::from(&self.cfg.binary) };
            let exclude: Vec<String> = if tun_mode {
                crate::killswitch::resolve(&[format!("{}:{}", self.cfg.server, self.cfg.port)])
                    .await
                    .iter()
                    .map(|i| match i {
                        IpAddr::V4(_) => format!("{i}/32"),
                        IpAddr::V6(_) => format!("{i}/128"),
                    })
                    .collect()
            } else {
                vec![]
            };
            let sp = rt.join("singbox.json");
            util::write_secret(&sp, &serde_json::to_string_pretty(&self.sb_config(&tun, sb_out, &exclude))?)?;
            self.files.push(sp.clone());
            util::run_in(&sbin, &["check", "-c", &sp.to_string_lossy()], None, &[])
                .await
                .context("sing-box отклонил конфигурацию")?;
            self.child = Some(launch("sing-box", &sbin, &["run", "-c"], &sp).await?);
        }
        Ok(())
    }

    async fn wait(&mut self) -> Result<()> {
        match (self.child.as_mut(), self.xray.as_mut()) {
            (Some(a), Some(b)) => {
                tokio::select! {
                    st = a.wait() => bail!("sing-box завершился: {}", st?),
                    st = b.wait() => bail!("xray завершился: {}", st?),
                }
            }
            (Some(a), None) => {
                let st = a.wait().await?;
                bail!("sing-box завершился: {st}")
            }
            (None, Some(b)) => {
                let st = b.wait().await?;
                bail!("xray завершился: {st}")
            }
            _ => Err(anyhow!("процесс не запущен")),
        }
    }

    async fn down(&mut self) -> Result<()> {
        if let Some(mut c) = self.child.take() {
            util::terminate(&mut c, Duration::from_secs(5)).await;
        }
        if let Some(mut x) = self.xray.take() {
            util::terminate(&mut x, Duration::from_secs(5)).await;
        }
        for f in self.files.drain(..) {
            let _ = std::fs::remove_file(f);
        }
        Ok(())
    }
}
