package com.mycontrol.power.data

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo

/**
 * mDNS discovery of Windows agents advertising `_mycontrol._tcp` (PROTOCOL.md).
 *
 * Best-effort: discovery depends on the phone and the PC being on the same
 * network and on the agent advertising the service. Manual IP entry (in the
 * pairing screen) always works and is the fallback. [stop] must be called
 * when the pairing screen leaves composition.
 */
class Discovery(context: Context) {

    data class FoundService(val name: String, val host: String, val port: Int)

    private val nsdManager: NsdManager =
        context.getSystemService(Context.NSD_SERVICE) as NsdManager

    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var resolveListener: NsdManager.ResolveListener? = null

    fun start(onFound: (FoundService) -> Unit) {
        stop()
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}

            override fun onServiceFound(service: NsdServiceInfo) {
                resolve(service, onFound)
            }

            override fun onServiceLost(service: NsdServiceInfo) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        discoveryListener = listener
        nsdManager.discoverServices("_mycontrol._tcp", NsdManager.PROTOCOL_DNS_SD, listener)
    }

    private fun resolve(service: NsdServiceInfo, onFound: (FoundService) -> Unit) {
        val listener = object : NsdManager.ResolveListener {
            override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}

            override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                val host = serviceInfo.host?.hostAddress ?: return
                onFound(FoundService(serviceInfo.serviceName, host, serviceInfo.port))
            }
        }
        resolveListener = listener
        nsdManager.resolveService(service, listener)
    }

    fun stop() {
        discoveryListener?.let { listener ->
            runCatching { nsdManager.stopServiceDiscovery(listener) }
            discoveryListener = null
        }
    }
}
