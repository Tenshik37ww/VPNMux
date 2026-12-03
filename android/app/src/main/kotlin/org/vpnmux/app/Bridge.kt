package org.vpnmux.app

import android.content.Intent
import android.provider.Settings
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Те же команды, что у Tauri-версии: интерфейс вызывает их через window.AndroidBridge.invoke. */
class Bridge(private val act: MainActivity, private val web: WebView) {
    private val io = Executors.newCachedThreadPool()
    private val store = ProfileStore(act)

    @JavascriptInterface
    fun invoke(cmd: String, args: String, id: Int) {
        io.execute {
            try {
                reply(id, true, dispatch(cmd, JSONObject(args)))
            } catch (e: Throwable) {
                reply(id, false, JSONObject.quote(e.message ?: e.toString()))
            }
        }
    }

    private fun reply(id: Int, ok: Boolean, json: String) {
        act.runOnUiThread { web.evaluateJavascript("window.__bridgeResult($id,$ok,$json)", null) }
    }

    private fun dispatch(cmd: String, a: JSONObject): String = when (cmd) {
        "profiles" -> JSONArray(store.list().map { it.toJson() }).toString()
        "save_profile" -> store.save(a.getString("name"), a.getString("toml")).toJson().toString()
        "save_openvpn" -> throw ProfileException("OpenVPN на Android не поддерживается")
        "delete_profile" -> { store.delete(a.getString("id")); "null" }
        "export_toml" -> JSONObject.quote(store.exportMasked(a.getString("id")))
        "connect" -> { connect(a.getString("id")); "null" }
        "disconnect" -> {
            act.startService(Intent(act, VpnmuxService::class.java).setAction(VpnmuxService.ACTION_STOP)); "null"
        }
        "status" -> VpnState.json().toString()
        "my_location" -> Net.geolocate("")?.let { JSONArray().put(it.first).put(it.second).put(it.third).toString() } ?: "null"
        "fetch_subscription" -> {
            val u = a.getString("url").trim()
            if (!(u.startsWith("https://") || u.startsWith("http://"))) throw ProfileException("нужна ссылка http(s)")
            JSONObject.quote(Net.get(u, ua = "v2rayN/7.0"))
        }
        // на Android kill-switch — системная функция «Постоянный VPN» + «Блокировать соединения без VPN»
        "release_network" -> {
            act.runOnUiThread { act.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }; "null"
        }
        "tray_status" -> "null"
        else -> throw IllegalArgumentException("неизвестная команда: $cmd")
    }

    private fun connect(id: String) {
        val granted = CompletableFuture<Boolean>()
        act.runOnUiThread { act.requestVpn { granted.complete(it) } }
        if (!granted.get(120, TimeUnit.SECONDS)) throw IllegalStateException("Разрешение VPN не выдано")
        VpnState.set("starting", "Запуск…")
        VpnState.id = id
        ContextCompat.startForegroundService(
            act, Intent(act, VpnmuxService::class.java).setAction(VpnmuxService.ACTION_START).putExtra("id", id)
        )
    }
}
