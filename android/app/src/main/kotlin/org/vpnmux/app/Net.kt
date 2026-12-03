package org.vpnmux.app

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL

object Net {
    fun get(url: String, ua: String = "vpnmux", limit: Int = 4_000_000, timeoutMs: Int = 20_000): String {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = timeoutMs
        c.readTimeout = timeoutMs
        c.instanceFollowRedirects = true
        c.setRequestProperty("User-Agent", ua)
        try {
            if (c.responseCode !in 200..299) throw IOException("HTTP ${c.responseCode}")
            val out = ByteArrayOutputStream()
            c.inputStream.use { s ->
                val buf = ByteArray(8192)
                var total = 0
                while (true) {
                    val n = s.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > limit) throw IOException("ответ слишком большой")
                    out.write(buf, 0, n)
                }
            }
            return out.toString("UTF-8")
        } finally {
            c.disconnect()
        }
    }

    /** (широта, долгота, "Город, Страна"); пустой host — собственный IP. */
    fun geolocate(host: String): Triple<Double, Double, String>? = try {
        val ip = if (host.isEmpty()) "" else InetAddress.getByName(host).hostAddress
        val j = JSONObject(get("https://ipwho.is/$ip"))
        if (!j.optBoolean("success", true)) null
        else Triple(j.getDouble("latitude"), j.getDouble("longitude"), "${j.optString("city")}, ${j.optString("country")}")
    } catch (e: Exception) { null }

    /** IPv4 в приоритете: встроенные в движки резолверы Go на Android ненадёжны, поэтому резолвим сами. */
    fun resolve(host: String): String =
        InetAddress.getAllByName(host).let { a -> (a.firstOrNull { it.address.size == 4 } ?: a.first()).hostAddress!! }
}
