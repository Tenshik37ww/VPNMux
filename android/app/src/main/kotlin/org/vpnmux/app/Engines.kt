package org.vpnmux.app

import org.json.JSONArray
import org.json.JSONObject
import org.tomlj.TomlParseResult

/** Конфиги движков: Xray (VLESS, все транспорты) и Hysteria (Hysteria2). Оба слушают локальный SOCKS5 с паролем. */
object Engines {
    private fun JSONObject.putIf(k: String, v: Any?): JSONObject { if (v != null) put(k, v); return this }
    private fun json(s: String?): JSONObject? = try { s?.let { JSONObject(it) } } catch (e: Exception) { null }

    fun xray(t: TomlParseResult, serverAddr: String, socksPort: Int, pass: String): String {
        val server = t.getString("server")!!
        val port = t.getLong("port")!!.toInt()
        val transport = t.getString("transport") ?: "tcp"
        val security = t.getString("security") ?: "none"
        val sni = t.getString("sni") ?: t.getString("host") ?: server   // SNI — исходное имя, а не IP
        val path = t.getString("path") ?: "/"
        val host = t.getString("host")

        val user = JSONObject().put("id", t.getString("uuid")).put("encryption", "none")
        t.getString("flow")?.takeIf { it.isNotEmpty() }?.let { user.put("flow", it) }

        val ss = JSONObject().put("network", if (transport == "http") "h2" else transport)
        when (transport) {
            "ws" -> ss.put("wsSettings", JSONObject().put("path", path).putIf("headers", host?.let { JSONObject().put("Host", it) }))
            "grpc" -> ss.put("grpcSettings", JSONObject().put("serviceName", t.getString("service_name") ?: ""))
            "http" -> ss.put("httpSettings", JSONObject().put("path", path).putIf("host", host?.let { JSONArray().put(it) }))
            "httpupgrade" -> ss.put("httpupgradeSettings", JSONObject().put("path", path).putIf("host", host))
            "xhttp" -> ss.put("xhttpSettings", JSONObject().put("path", path).putIf("host", host)
                .putIf("mode", t.getString("xhttp_mode")).putIf("extra", json(t.getString("extra"))))
            "kcp" -> ss.put("kcpSettings", JSONObject().putIf("mtu", t.getLong("mtu")).putIf("tti", t.getLong("tti"))
                .putIf("seed", t.getString("seed"))
                .putIf("header", t.getString("header_type")?.takeIf { it != "none" }?.let { JSONObject().put("type", it) }))
        }
        json(t.getString("finalmask"))?.let { ss.put("finalmask", it) }

        when (security) {
            "reality" -> ss.put("security", "reality").put("realitySettings", JSONObject()
                .put("serverName", sni).put("fingerprint", t.getString("fingerprint") ?: "chrome")
                .put("publicKey", t.getString("public_key")).put("shortId", t.getString("short_id") ?: "")
                .putIf("spiderX", t.getString("spider_x")))
            "tls" -> ss.put("security", "tls").put("tlsSettings", JSONObject().put("serverName", sni)
                .putIf("allowInsecure", if (t.getBoolean("insecure") == true) true else null)
                .putIf("fingerprint", t.getString("fingerprint"))
                .putIf("alpn", t.getArray("alpn")?.toList()?.takeIf { it.isNotEmpty() }?.let { JSONArray(it) }))
            else -> ss.put("security", "none")
        }

        val vless = JSONObject().put("tag", "proxy").put("protocol", "vless")
            .put("settings", JSONObject().put("vnext", JSONArray().put(JSONObject()
                .put("address", serverAddr).put("port", port).put("users", JSONArray().put(user)))))
            .put("streamSettings", ss)

        val inbound = JSONObject().put("tag", "socks-in").put("listen", "127.0.0.1").put("port", socksPort).put("protocol", "socks")
            .put("settings", JSONObject().put("udp", true).put("ip", "127.0.0.1").put("auth", "password")
                .put("accounts", JSONArray().put(JSONObject().put("user", "vpnmux").put("pass", pass))))

        return JSONObject()
            .put("log", JSONObject().put("loglevel", "warning"))
            .put("inbounds", JSONArray().put(inbound))
            .put("outbounds", JSONArray().put(vless).put(JSONObject().put("tag", "direct").put("protocol", "freedom")))
            .toString(2)
    }

    /** serverAddr — "ip:порт" (допускается диапазон портов: "ip:443,20000-30000"). */
    fun hysteria(t: TomlParseResult, serverAddr: String, socksPort: Int, pass: String): String {
        val orig = t.getString("server")!!
        val sni = t.getString("sni") ?: orig.substringBeforeLast(':').trim('[', ']')
        val tls = JSONObject().put("sni", sni)
        if (t.getBoolean("insecure") == true) tls.put("insecure", true)
        t.getString("pin_sha256")?.let { tls.put("pinSHA256", it) }
        val c = JSONObject().put("server", serverAddr).put("auth", t.getString("password")).put("tls", tls)
        t.getString("obfs_password")?.let {
            c.put("obfs", JSONObject().put("type", "salamander").put("salamander", JSONObject().put("password", it)))
        }
        val bw = JSONObject()
        t.getLong("up_mbps")?.let { bw.put("up", "$it mbps") }
        t.getLong("down_mbps")?.let { bw.put("down", "$it mbps") }
        if (bw.length() > 0) c.put("bandwidth", bw)
        c.put("socks5", JSONObject().put("listen", "127.0.0.1:$socksPort").put("username", "vpnmux").put("password", pass))
        return c.toString(2)   // JSON — корректный YAML
    }
}
