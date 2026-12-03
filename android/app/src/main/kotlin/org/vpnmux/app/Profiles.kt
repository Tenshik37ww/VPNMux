package org.vpnmux.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import org.tomlj.Toml
import org.tomlj.TomlParseResult
import java.io.File

class ProfileException(msg: String) : Exception(msg)

data class ProfileInfo(
    val id: String, val name: String, val protocol: String, val endpoint: String,
    val lat: Double?, val lon: Double?, val place: String,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("id", id).put("name", name).put("protocol", protocol).put("endpoint", endpoint)
        .put("lat", lat ?: JSONObject.NULL).put("lon", lon ?: JSONObject.NULL).put("place", place)

    companion object {
        fun from(o: JSONObject) = ProfileInfo(
            o.getString("id"), o.getString("name"), o.getString("protocol"), o.getString("endpoint"),
            if (o.isNull("lat")) null else o.getDouble("lat"),
            if (o.isNull("lon")) null else o.getDouble("lon"),
            o.optString("place", ""),
        )
    }
}

/** Разбор и проверка профилей (тот же TOML-формат, что и в десктопной версии). */
object Profiles {
    private val PROTOS = setOf("hysteria2", "vless", "amneziawg", "amneziawg2", "amneziawg3")
    private val UUID = Regex("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")

    private fun need(ok: Boolean, msg: String) { if (!ok) throw ProfileException(msg) }

    fun parse(text: String): TomlParseResult {
        val r = Toml.parse(text)
        if (r.hasErrors()) throw ProfileException("Ошибка в профиле: ${r.errors().first().message}")
        val p = r.getString("protocol") ?: throw ProfileException("В профиле не указан protocol")
        if (p == "openvpn") throw ProfileException("OpenVPN на Android не поддерживается")
        need(p in PROTOS, "Неизвестный protocol: $p")
        when (p) {
            "hysteria2" -> {
                need(r.getString("server")?.contains(':') == true, "hysteria2: server должен быть host:port")
                need(!r.getString("password").isNullOrEmpty(), "hysteria2: пустой password")
            }
            "vless" -> {
                need(r.getString("uuid")?.let { UUID.matches(it) } == true, "vless: некорректный uuid")
                need(!r.getString("server").isNullOrEmpty() && (r.getLong("port") ?: 0L) in 1..65535, "vless: не заданы server/port")
                need((r.getString("security") ?: "none") in setOf("none", "tls", "reality"), "vless: security должен быть none, tls или reality")
                need((r.getString("transport") ?: "tcp") in setOf("tcp", "ws", "grpc", "http", "httpupgrade", "xhttp", "kcp"), "vless: неподдерживаемый транспорт")
                need(r.getString("security") != "reality" || !r.getString("public_key").isNullOrEmpty(), "vless: для reality нужен public_key (pbk)")
                for (k in listOf("extra", "finalmask")) r.getString(k)?.let {
                    try { JSONObject(it) } catch (e: Exception) { throw ProfileException("vless: `$k` — некорректный JSON") }
                }
            }
            else -> {
                need((r.getString("private_key") ?: "").length == 44, "AmneziaWG: private_key должен быть ключом WireGuard (44 символа)")
                need(r.getArray("address")?.isEmpty == false, "AmneziaWG: не задан address")
                val peer = r.getTable("peer") ?: throw ProfileException("AmneziaWG: нет раздела [peer]")
                need((peer.getString("public_key") ?: "").length == 44, "AmneziaWG: некорректный peer.public_key")
                need(peer.getString("endpoint")?.contains(':') == true, "AmneziaWG: peer.endpoint должен быть host:port")
            }
        }
        return r
    }

    fun endpoint(r: TomlParseResult): String = when (r.getString("protocol")) {
        "hysteria2" -> r.getString("server") ?: ""
        "vless" -> "${r.getString("server")}:${r.getLong("port")}"
        else -> r.getTable("peer")?.getString("endpoint") ?: ""
    }

    fun hostOf(ep: String): String =
        ep.substringBeforeLast(':').trim('[', ']')
}

/** Генерация wg-quick-конфига для библиотеки AmneziaWG (все ключи 1.x / 2.0 / 3.x). */
object AwgConf {
    private val OBF = listOf(
        "jc" to "Jc", "jmin" to "Jmin", "jmax" to "Jmax",
        "s1" to "S1", "s2" to "S2", "s3" to "S3", "s4" to "S4",
        "h1" to "H1", "h2" to "H2", "h3" to "H3", "h4" to "H4",
        "i1" to "I1", "i2" to "I2", "i3" to "I3", "i4" to "I4", "i5" to "I5",
        "header_protection_key" to "HeaderProtectionKey",
        "content_padding_addition" to "ContentPaddingAddition",
        "rekey_after_time" to "RekeyAfterTime", "rekey_timeout" to "RekeyTimeout",
        "reject_after_time" to "RejectAfterTime", "keepalive_timeout" to "KeepaliveTimeout",
        "max_handshake_attempts" to "MaxHandshakeAttempts",
        "random_trailers" to "RandomTrailers", "disable_cookies" to "DisableCookies",
    )

    fun render(r: TomlParseResult): String {
        val sb = StringBuilder("[Interface]\n")
        sb.append("PrivateKey = ${r.getString("private_key")}\n")
        sb.append("Address = ${r.getArray("address")!!.toList().joinToString(", ")}\n")
        r.getArray("dns")?.toList()?.takeIf { it.isNotEmpty() }?.let { sb.append("DNS = ${it.joinToString(", ")}\n") }
        r.getLong("mtu")?.let { sb.append("MTU = $it\n") }
        r.getTable("obfuscation")?.let { o -> for ((k, name) in OBF) o.get(k)?.let { sb.append("$name = $it\n") } }
        val p = r.getTable("peer")!!
        sb.append("\n[Peer]\nPublicKey = ${p.getString("public_key")}\n")
        p.getString("preshared_key")?.let { sb.append("PresharedKey = $it\n") }
        sb.append("Endpoint = ${p.getString("endpoint")}\n")
        sb.append("AllowedIPs = ${p.getArray("allowed_ips")?.toList()?.joinToString(", ") ?: "0.0.0.0/0, ::/0"}\n")
        p.getLong("persistent_keepalive")?.let { sb.append("PersistentKeepalive = $it\n") }
        return sb.toString()
    }
}

/** Хранилище профилей в приватном каталоге приложения. */
class ProfileStore(ctx: Context) {
    private val dir = File(ctx.filesDir, "profiles").also { it.mkdirs() }
    private val idx = File(dir, "index.json")

    @Synchronized
    fun list(): List<ProfileInfo> = try {
        val a = JSONArray(idx.readText())
        (0 until a.length()).map { ProfileInfo.from(a.getJSONObject(it)) }
    } catch (e: Exception) { emptyList() }

    private fun saveIdx(l: List<ProfileInfo>) {
        idx.writeText(JSONArray(l.map { it.toJson() }).toString())
    }

    fun read(id: String): String = File(dir, "${safe(id)}.toml").readText()

    private fun safe(id: String): String {
        if (id.isEmpty() || !id.all { it.isLetterOrDigit() }) throw ProfileException("некорректный id профиля")
        return id
    }

    fun save(name: String, toml: String): ProfileInfo {
        val r = Profiles.parse(toml)
        val id = java.lang.Long.toHexString(System.currentTimeMillis()) + (0..99).random()
        val f = File(dir, "$id.toml")
        f.writeText(toml)
        f.setReadable(false, false); f.setReadable(true, true)
        val ep = Profiles.endpoint(r)
        val geo = Net.geolocate(Profiles.hostOf(ep))
        val info = ProfileInfo(id, name, r.getString("protocol")!!, ep, geo?.first, geo?.second, geo?.third ?: "")
        synchronized(this) { saveIdx(listOf(info) + list()) }
        return info
    }

    @Synchronized
    fun delete(id: String) {
        safe(id)
        saveIdx(list().filter { it.id != id })
        File(dir, "$id.toml").delete()
    }

    /** TOML без секретов — для копирования. */
    fun exportMasked(id: String): String {
        val secret = setOf("private_key", "password", "preshared_key", "obfs_password", "uuid", "header_protection_key")
        return read(id).lines().joinToString("\n") { l ->
            val k = l.substringBefore('=').trim()
            if (k in secret) "$k = \"***\"" else l
        }
    }
}
