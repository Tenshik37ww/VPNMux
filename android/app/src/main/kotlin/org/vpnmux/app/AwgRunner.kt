package org.vpnmux.app

import android.content.Context
import org.amnezia.awg.backend.GoBackend
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.config.Config
import java.io.BufferedReader
import java.io.StringReader

/** AmneziaWG через библиотеку amneziawg-android (свой VpnService внутри библиотеки). */
class AwgRunner(ctx: Context) {
    private val backend = GoBackend(ctx.applicationContext)
    private val tunnel = object : Tunnel {
        override fun getName(): String = "vpnmux"
        override fun onStateChange(newState: Tunnel.State) {}
    }

    fun up(conf: String) {
        val cfg = Config.parse(BufferedReader(StringReader(conf)))
        backend.setState(tunnel, Tunnel.State.UP, cfg)
    }

    fun isUp(): Boolean = backend.getState(tunnel) == Tunnel.State.UP

    fun down() {
        try { backend.setState(tunnel, Tunnel.State.DOWN, null) } catch (_: Exception) {}
    }
}
