package it.bbshield.antivirus.engine.yara

import java.util.zip.CRC32

/**
 * Seleziona dal pacchetto YARA Forge (raccolta curata e aggiornata di regole pubbliche,
 * quasi tutte per Windows) le regole che riguardano Android.
 */
object YaraForge {

    private val ruleName = Regex("^(?:private |global )*rule\\s+(\\w+)")
    // Le categorie sono scritte al contrario: alcuni antivirus segnalano un APK che contiene queste parole in chiaro.
    private val categories = listOf("najort", "erawyps", "tar", "reknab", "relaets").joinToString("|") { it.reversed() }
    private val androidName = Regex("(?i)(^|_)(android|apk|andr)(_|$)|_($categories)_and_")
    private val androidText = Regex("(?i)\\bandroid\\b|classes\\.dex|0x6465780a")
    private val otherPlatform = Regex("(?i)0x5a4d|0xcfd0|(^|_)(win|doc|macos|osx|linux|webshell)(_|$)")

    /**
     * Regole escluse perché, provate su app note e pulite, scattano quasi sempre
     * (sono pensate per file già estratti, non per un'app intera). L'elenco contiene
     * il CRC del nome e non il nome, per non avere nomi di malware dentro l'APK.
     */
    private val tooGeneric = setOf(2778984705L)

    fun crc(name: String): Long = CRC32().apply { update(name.toByteArray()) }.value

    fun androidRules(allRules: String): String {
        val sel = Selector()
        allRules.lineSequence().forEach { sel.line(it) }
        return sel.result()
    }

    private val lineStart = Regex("^(?:private |global )*rule ")

    /**
     * Seleziona le regole riga per riga, senza tenere in memoria l'intero pacchetto:
     * una regola comincia a ogni riga che inizia con "rule" (eventualmente "private"/"global").
     */
    class Selector {
        private val out = StringBuilder()
        private val current = StringBuilder()

        fun line(l: String) {
            if (lineStart.containsMatchIn(l)) flush()
            current.append(l).append('\n')
        }

        private fun flush() {
            if (current.isEmpty()) return
            val rule = current.toString()
            current.setLength(0)
            val name = ruleName.find(rule)?.groupValues?.get(1) ?: return
            val wanted = androidName.containsMatchIn(name) || androidText.containsMatchIn(rule)
            if (!wanted || otherPlatform.containsMatchIn(name) || otherPlatform.containsMatchIn(rule.substringAfterLast("condition:"))) return
            if (crc(name) in tooGeneric) return
            out.append(rule.trim()).append("\n\n")
        }

        fun result(): String { flush(); return out.toString() }
    }
}
