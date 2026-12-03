package org.vpnmux.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.Executors

/** Состояние туннеля, которое читает интерфейс (команда status). */
object VpnState {
    @Volatile var phase = "idle"
    @Volatile var message = ""
    @Volatile var since = 0L
    @Volatile var id = ""
    @Volatile var log: List<String> = emptyList()

    fun set(p: String, m: String = "") {
        phase = p; message = m
        if (p == "up") since = System.currentTimeMillis()
    }

    fun json(): JSONObject = JSONObject().put("phase", phase).put("message", message)
        .put("progress", JSONObject.NULL).put("since", since).put("id", id).put("ks", false)
}

class VpnmuxService : VpnService() {
    companion object {
        const val ACTION_START = "org.vpnmux.app.START"
        const val ACTION_STOP = "org.vpnmux.app.STOP"
        private const val CHANNEL = "vpn"
        private const val NOTIF_ID = 1
    }

    private val worker = Executors.newSingleThreadExecutor()
    private var tun: ParcelFileDescriptor? = null
    private var proc: Process? = null
    private var awg: AwgRunner? = null
    @Volatile private var active = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> worker.execute { stopTunnel("stopped"); stopSelf() }
            else -> {
                val id = intent?.getStringExtra("id")
                if (id == null) { stopSelf(); return START_NOT_STICKY }
                foreground("Запуск…")
                worker.execute { start(id) }
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {   // пользователь отозвал разрешение или включил другой VPN
        worker.execute { stopTunnel("stopped"); stopSelf() }
    }

    override fun onDestroy() {
        stopTunnel(null)
        worker.shutdownNow()
        super.onDestroy()
    }

    // ───────────── запуск ─────────────
    private fun start(id: String) {
        if (active) return
        active = true
        try {
            VpnState.id = id
            VpnState.set("starting", "Подготовка…")
            val store = ProfileStore(this)
            val info = store.list().firstOrNull { it.id == id } ?: throw IllegalStateException("профиль не найден")
            val t = Profiles.parse(store.read(id))
            VpnState.set("connecting", "Подключение: ${info.name}")
            val proto = t.getString("protocol")!!
            if (proto.startsWith("amneziawg")) startAwg(t) else startSocksEngine(t, proto)
            VpnState.set("up")
            foreground("Подключено: ${info.name}")
            monitor()
        } catch (e: Throwable) {
            val log = VpnState.log.takeLast(6).joinToString("\n")
            stopTunnel(null)
            VpnState.set("error", (e.message ?: e.toString()) + if (log.isNotEmpty()) "\n$log" else "")
            stopSelf()
        }
    }

    private fun startAwg(t: org.tomlj.TomlParseResult) {
        val runner = AwgRunner(this)
        awg = runner
        runner.up(AwgConf.render(t))
    }

    /** Hysteria2 и VLESS: локальный движок с SOCKS5 + hev-socks5-tunnel поверх TUN. */
    private fun startSocksEngine(t: org.tomlj.TomlParseResult, proto: String) {
        val lib = File(applicationInfo.nativeLibraryDir, if (proto == "hysteria2") "libhysteria.so" else "libxray.so")
        if (!lib.exists()) throw IllegalStateException("Не найден ${lib.name}: выполните scripts/fetch_android_engines.py и пересоберите APK")

        val port = ServerSocket(0).use { it.localPort }
        val pass = ByteArray(12).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }

        // адрес сервера резолвим сами (до VPN), SNI остаётся исходным именем
        val (config, cmd) = if (proto == "hysteria2") {
            val orig = t.getString("server")!!
            val host = Profiles.hostOf(orig)
            val addr = Net.resolve(host).let { ip -> if (ip.contains(':')) "[$ip]" else ip } + ":" + orig.substringAfterLast(':')
            Engines.hysteria(t, addr, port, pass) to listOf(lib.path, "client", "-c")
        } else {
            val addr = Net.resolve(t.getString("server")!!)
            Engines.xray(t, addr, port, pass) to listOf(lib.path, "run", "-c")
        }
        val cfg = File(cacheDir, "engine.json")
        cfg.writeText(config)
        cfg.setReadable(false, false); cfg.setReadable(true, true)

        val p = ProcessBuilder(cmd + cfg.path).redirectErrorStream(true).directory(filesDir).start()
        proc = p
        Thread {
            p.inputStream.bufferedReader().forEachLine { l -> VpnState.log = (VpnState.log + l).takeLast(40) }
        }.apply { isDaemon = true }.start()

        // ждём, пока движок откроет SOCKS-порт
        var ready = false
        for (i in 0 until 40) {
            if (!p.isAlive) throw IllegalStateException("${lib.name} завершился: ${p.exitValue()}")
            try { Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 200); ready = true } } catch (_: Exception) {}
            if (ready) break
            Thread.sleep(200)
        }
        if (!ready) throw IllegalStateException("движок не открыл SOCKS-порт")

        val b = Builder().setSession("vpnmux").setMtu(1400)
            .addAddress("198.18.0.2", 30).addAddress("fc00::2", 126)
            .addRoute("0.0.0.0", 0).addRoute("::", 0)
            .addDnsServer("1.1.1.1").addDnsServer("2606:4700:4700::1111")
        b.addDisallowedApplication(packageName)   // движки — часть нашего приложения: их трафик идёт мимо туннеля, петли нет
        val fd = b.establish() ?: throw IllegalStateException("Не выдано разрешение VPN")
        tun = fd

        val hev = File(cacheDir, "hev.yml")
        hev.writeText(
            """
            tunnel:
              mtu: 1400
              ipv4: 198.18.0.1
              ipv6: 'fc00::1'
            socks5:
              port: $port
              address: 127.0.0.1
              udp: 'udp'
              username: vpnmux
              password: $pass
            misc:
              log-level: warn
            """.trimIndent()
        )
        if (!TProxyService.TProxyStartService(hev.path, fd.fd)) throw IllegalStateException("не удалось запустить hev-socks5-tunnel")
    }

    private fun monitor() {
        Thread {
            while (active) {
                Thread.sleep(3000)
                val dead = proc?.let { !it.isAlive } == true || awg?.let { !it.isUp() } == true
                if (dead && active) {
                    worker.execute {
                        val log = VpnState.log.takeLast(4).joinToString("\n")
                        stopTunnel(null)
                        VpnState.set("error", "Туннель оборвался" + if (log.isNotEmpty()) "\n$log" else "")
                        stopSelf()
                    }
                    break
                }
            }
        }.apply { isDaemon = true }.start()
    }

    @Synchronized
    private fun stopTunnel(finalPhase: String?) {
        active = false
        try { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() } catch (_: Throwable) {}
        proc?.let { it.destroy(); try { it.waitFor() } catch (_: Exception) {}; it.destroyForcibly() }
        proc = null
        awg?.down(); awg = null
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        if (finalPhase != null) VpnState.set(finalPhase)
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    // ───────────── уведомление ─────────────
    private fun foreground(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) nm.createNotificationChannel(NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, VpnmuxService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        val n: Notification = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_vpn).setContentTitle("vpnmux").setContentText(text)
            .setContentIntent(open).setOngoing(true)
            .addAction(0, "Отключить", stop).build()
        ServiceCompat.startForeground(this, NOTIF_ID, n, if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0)
    }
}
