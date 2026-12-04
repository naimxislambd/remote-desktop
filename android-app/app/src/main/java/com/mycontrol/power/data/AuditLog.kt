package com.mycontrol.power.data

import android.content.Context
import com.mycontrol.power.model.AuditEntry
import java.io.File
import org.json.JSONObject

/**
 * Local audit log: append-only JSONL file in the app's private files dir
 * (one entry per line, same schema as the Windows agent and the gateway —
 * PROTOCOL.md). Shown in the dashboard history. Never contains secrets,
 * HMACs or pairing codes; callers are responsible for keeping [AuditEntry.detail]
 * free of them.
 */
class AuditLog(context: Context) {

    private val file = File(context.filesDir, "audit.log")

    @Synchronized
    fun append(entry: AuditEntry) {
        runCatching {
            file.appendText(entry.toJson().toString() + "\n", Charsets.UTF_8)
        }
    }

    /** Newest first, up to [limit] entries. Corrupt lines are skipped. */
    fun readLast(limit: Int = 50): List<AuditEntry> {
        if (!file.exists()) return emptyList()
        return runCatching {
            file.readLines(Charsets.UTF_8)
                .asReversed()
                .take(limit)
                .mapNotNull { line ->
                    runCatching { AuditEntry.fromJson(JSONObject(line)) }.getOrNull()
                }
        }.getOrDefault(emptyList())
    }
}
