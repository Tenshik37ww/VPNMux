pub mod amnezia;
pub mod hysteria2;
pub mod openvpn;
pub mod vless;

use crate::{
    config::{AwgVersion, Profile},
    daemon, killswitch,
};
use anyhow::{anyhow, Result};
use std::time::Duration;

#[allow(async_fn_in_trait)]
pub trait Tunnel {
    fn name(&self) -> &'static str;
    /// Имя сетевого интерфейса туннеля (для kill-switch), если известно.
    fn iface(&self) -> Option<String> {
        None
    }
    async fn up(&mut self) -> Result<()>;
    async fn wait(&mut self) -> Result<()>;
    async fn down(&mut self) -> Result<()>;
}

pub async fn run(profile: Profile, ks: Option<bool>) -> Result<()> {
    let eps = profile.endpoints();
    match profile {
        Profile::Hysteria2(c) => supervise(hysteria2::Hysteria2::new(c), eps, ks).await,
        Profile::AmneziaWg(c) => supervise(amnezia::Amnezia::new(c, AwgVersion::V1), eps, ks).await,
        Profile::AmneziaWg2(c) => supervise(amnezia::Amnezia::new(c, AwgVersion::V2), eps, ks).await,
        Profile::AmneziaWg3(c) => supervise(amnezia::Amnezia::new(c, AwgVersion::V3), eps, ks).await,
        Profile::OpenVpn(c) => supervise(openvpn::OpenVpn::new(c), eps, ks).await,
        Profile::Vless(c) => supervise(vless::Vless::new(c), eps, ks).await,
    }
}

async fn shutdown_signal() {
    let stop = async {
        while !daemon::stop_requested() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM");
        let mut int = signal(SignalKind::interrupt()).expect("SIGINT");
        tokio::select! { _ = term.recv() => {}, _ = int.recv() => {}, _ = stop => {} }
    }
    #[cfg(windows)]
    {
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = stop => {} }
    }
}

async fn supervise<T: Tunnel>(mut t: T, eps: Vec<String>, ks: Option<bool>) -> Result<()> {
    let name = t.name();
    // адреса серверов разрешаем до подключения: после включения блокировки DNS уже не сработает
    let ips = if ks.is_some() { killswitch::resolve(&eps).await } else { vec![] };
    daemon::set_state("connecting", &format!("Подключение: {name}"), None);
    if let Err(e) = t.up().await {
        let _ = t.down().await;
        return Err(e.context(format!("{name}: не удалось поднять туннель")));
    }
    if let Some(lan) = ks {
        if let Err(e) = killswitch::engage(&ips, t.iface().as_deref(), lan).await {
            let _ = t.down().await;
            let _ = killswitch::release().await;
            return Err(e.context("не удалось включить kill-switch, туннель остановлен"));
        }
    }
    daemon::set_state("up", name, None);
    tracing::info!("{name}: туннель поднят (kill-switch: {})", ks.is_some());

    let result = tokio::select! {
        _ = shutdown_signal() => Ok(()),
        r = t.wait() => r.and_then(|_| Err(anyhow!("{name}: туннель оборвался, трафик заблокирован kill-switch"))),
    };
    // обычная остановка пользователем — снимаем блокировку; при обрыве она остаётся
    if result.is_ok() && ks.is_some() {
        let _ = killswitch::release().await;
    }
    if let Err(e) = t.down().await {
        tracing::warn!("ошибка при остановке: {e:#}");
    }
    result
}
