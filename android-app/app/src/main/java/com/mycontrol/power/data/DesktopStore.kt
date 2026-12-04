package com.mycontrol.power.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.mycontrol.power.model.Desktop
import org.json.JSONArray

/**
 * Per-desktop store + pairing-secret storage + settings.
 *
 * - Desktop records (name, agent IP, MAC, gateway URL, last_seen) live in a
 *   plain SharedPreferences file as one JSON array — none of it is secret.
 * - Pairing secrets live ONLY in EncryptedSharedPreferences, keyed by
 *   device_id. They are never written to the desktop record, the audit log,
 *   or any other file.
 * - Settings: biometric re-auth before destructive actions (default ON).
 */
class DesktopStore(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("mycontrol_desktops", Context.MODE_PRIVATE)

    private val settings: SharedPreferences =
        context.getSharedPreferences("mycontrol_settings", Context.MODE_PRIVATE)

    private val secrets: SharedPreferences = runCatching {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context,
            "mycontrol_secrets",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }.getOrElse { cause ->
        // No silent fallback to plain storage: a pairing secret must never be
        // written unencrypted. Fail loudly so the problem is visible.
        throw IllegalStateException("EncryptedSharedPreferences unavailable", cause)
    }

    // ---- desktops ----------------------------------------------------------

    fun getDesktops(): List<Desktop> {
        val raw = prefs.getString(KEY_DESKTOPS, null) ?: return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            List(array.length()) { i -> Desktop.fromJson(array.getJSONObject(i)) }
        }.getOrDefault(emptyList())
    }

    fun saveDesktop(desktop: Desktop) {
        val updated = getDesktops().filter { it.id != desktop.id } + desktop
        persist(updated)
        if (activeDesktopId() == null) setActiveDesktopId(desktop.id)
    }

    fun updateDesktop(desktop: Desktop) = saveDesktop(desktop)

    fun removeDesktop(id: String) {
        persist(getDesktops().filter { it.id != id })
        removeSecret(id)
        if (activeDesktopId() == id) {
            setActiveDesktopId(getDesktops().firstOrNull()?.id)
        }
    }

    fun getDesktop(id: String): Desktop? = getDesktops().firstOrNull { it.id == id }

    fun activeDesktopId(): String? = prefs.getString(KEY_ACTIVE, null)

    fun setActiveDesktopId(id: String?) {
        prefs.edit().putString(KEY_ACTIVE, id).apply()
    }

    fun activeDesktop(): Desktop? = activeDesktopId()?.let { getDesktop(it) }
        ?: getDesktops().firstOrNull()

    private fun persist(desktops: List<Desktop>) {
        val array = JSONArray()
        desktops.forEach { array.put(it.toJson()) }
        prefs.edit().putString(KEY_DESKTOPS, array.toString()).apply()
    }

    // ---- pairing secrets (encrypted only) ----------------------------------

    fun saveSecret(deviceId: String, secret: String) {
        secrets.edit().putString(deviceId, secret).apply()
    }

    fun getSecret(deviceId: String): String? = secrets.getString(deviceId, null)

    fun removeSecret(deviceId: String) {
        secrets.edit().remove(deviceId).apply()
    }

    // ---- settings ----------------------------------------------------------

    /** Biometric re-auth before Shutdown / Restart / Force Shutdown. Default ON. */
    var biometricForDestructive: Boolean
        get() = settings.getBoolean(KEY_BIOMETRIC, true)
        set(value) {
            settings.edit().putBoolean(KEY_BIOMETRIC, value).apply()
        }

    companion object {
        private const val KEY_DESKTOPS = "desktops_v1"
        private const val KEY_ACTIVE = "active_desktop_id"
        private const val KEY_BIOMETRIC = "biometric_for_destructive"
    }
}
