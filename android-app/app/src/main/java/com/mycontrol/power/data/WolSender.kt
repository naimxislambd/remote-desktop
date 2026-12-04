package com.mycontrol.power.data

import android.annotation.SuppressLint
import android.content.Context
import android.net.wifi.WifiManager
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * Wake-on-LAN sender — direct LAN path (PROTOCOL.md).
 *
 * Magic Packet: 6 × 0xFF followed by 16 × the 6 MAC bytes = 102 bytes.
 * Sent to UDP port 9 (and also port 7 as a second packet), to:
 *  - 255.255.255.255 (limited broadcast),
 *  - the subnet directed broadcast (from the Wi-Fi interface IP/netmask),
 *  - any configured broadcast address.
 * 3 packets per destination, 100 ms apart.
 *
 * Callers must run [send] on Dispatchers.IO (it blocks on Thread.sleep).
 * Returns the number of packets actually handed to the socket. That number
 * proves packets were SENT — it says nothing about whether the PC woke up.
 * Only a later authenticated GET /status success may set the state to online.
 */
object WolSender {

    /** Accepts AA:BB:CC:DD:EE:FF, AA-BB-... or bare hex; validates 6 bytes. */
    fun parseMac(raw: String): ByteArray {
        val hex = raw.trim().replace(":", "").replace("-", "").replace(".", "")
        require(hex.length == 12) { "Invalid MAC address (expected 12 hex digits): $raw" }
        require(hex.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' }) {
            "Invalid MAC address (not hex): $raw"
        }
        return ByteArray(6) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    /** 102-byte Magic Packet for the given 6-byte MAC. */
    fun buildMagicPacket(mac: ByteArray): ByteArray {
        require(mac.size == 6) { "MAC must be exactly 6 bytes" }
        val packet = ByteArray(102)
        for (i in 0 until 6) packet[i] = 0xFF.toByte()
        for (i in 0 until 16) mac.copyInto(packet, 6 + i * 6)
        return packet
    }

    /**
     * Subnet directed broadcast, e.g. 192.168.1.255, from the Wi-Fi DHCP info.
     * Returns null when not on Wi-Fi or when no DHCP info is available.
     */
    @SuppressLint("MissingPermission") // ACCESS_WIFI_STATE is a normal permission.
    fun directedBroadcast(context: Context): String? {
        val wifi = context.applicationContext
            .getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return null
        val dhcp = wifi.dhcpInfo ?: return null
        if (dhcp.ipAddress == 0 || dhcp.netmask == 0) return null
        val broadcast = (dhcp.ipAddress and dhcp.netmask) or dhcp.netmask.inv()
        val bytes = byteArrayOf(
            (broadcast and 0xFF).toByte(),
            ((broadcast shr 8) and 0xFF).toByte(),
            ((broadcast shr 16) and 0xFF).toByte(),
            ((broadcast shr 24) and 0xFF).toByte()
        )
        return InetAddress.getByAddress(bytes).hostAddress
    }

    /**
     * Sends the Magic Packet. [macRaw] is the desktop's registered MAC,
     * [extraBroadcast] an optional configured broadcast address (from the
     * desktop record or a gateway wake request).
     */
    fun send(macRaw: String, context: Context, extraBroadcast: String?): Int {
        val mac = parseMac(macRaw)
        val packet = buildMagicPacket(mac)
        val destinations = linkedSetOf("255.255.255.255")
        directedBroadcast(context)?.let { destinations += it }
        extraBroadcast?.takeIf { it.isNotBlank() }?.let { destinations += it.trim() }

        var sent = 0
        DatagramSocket().use { socket ->
            socket.broadcast = true
            socket.soTimeout = 2000
            for (destination in destinations) {
                val address = InetAddress.getByName(destination)
                for (port in intArrayOf(9, 7)) {
                    repeat(3) {
                        socket.send(DatagramPacket(packet, packet.size, address, port))
                        sent++
                        Thread.sleep(100)
                    }
                }
            }
        }
        return sent
    }
}
