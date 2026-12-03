package org.vpnmux.app

/** JNI-обёртка hev-socks5-tunnel (собирается из подмодуля с -DPKGNAME=org/vpnmux/app). */
object TProxyService {
    external fun TProxyStartService(configPath: String, fd: Int): Boolean
    external fun TProxyStopService(): Boolean
    external fun TProxyIsRunning(): Boolean
    external fun TProxyGetStats(): LongArray

    init {
        System.loadLibrary("hev-socks5-tunnel")
    }
}
