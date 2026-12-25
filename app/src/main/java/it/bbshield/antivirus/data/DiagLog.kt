package it.bbshield.antivirus.data

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Registro degli eventi per la diagnostica (aggiornamenti, scansioni, errori).
 * File di testo privato dell'app, limitato a circa 200 KB: visibile solo
 * dall'area Diagnostica protetta da password.
 */
object DiagLog {
    private const val MAX_BYTES = 200 * 1024
    @Volatile private var file: File? = null

    /** Ultimo errore di scrittura del registro stesso, mostrato nella Diagnostica. */
    @Volatile var lastError: String? = null
    private val fmt = SimpleDateFormat("dd/MM HH:mm:ss", Locale.ITALY)

    fun init(ctx: Context) {
        file = File(ctx.applicationContext.filesDir, "diag.log")
    }

    @Synchronized
    fun log(tag: String, message: String) {
        val f = file ?: run { lastError = "registro non inizializzato"; return }
        try {
            if (f.length() > MAX_BYTES) {
                val keep = f.readText().takeLast(MAX_BYTES / 2).substringAfter('\n')
                f.writeText(keep)
            }
            f.appendText("${fmt.format(Date())} [$tag] ${message.take(2000)}\n")
        } catch (e: Throwable) {
            lastError = e.toString()
        }
    }

    @Synchronized
    fun tail(lines: Int): String = try {
        file?.takeIf { it.exists() }?.readLines()?.takeLast(lines)?.joinToString("\n") ?: ""
    } catch (e: Throwable) {
        "registro illeggibile: ${e.message}"
    }

    @Synchronized
    fun clear() { try { file?.delete() } catch (e: Throwable) {} }
}
