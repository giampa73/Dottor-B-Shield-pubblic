package it.bbshield.antivirus.engine

/**
 * Legge liste di hash in formato testo. Formati accettati, una voce per riga:
 *  - hash semplice (SHA-256 o MD5), opzionalmente seguito da spazio/tab/';' e un nome;
 *  - formato database hash di ClamAV: hash:dimensione:NomeFirma (.hsb = SHA-256, .hdb = MD5).
 * Le righe che iniziano con '#' sono commenti.
 */
object HashListParser {

    data class Entry(val hash: String, val type: String, val name: String?)

    fun parse(text: String): List<Entry> {
        val out = ArrayList<Entry>()
        for (raw in text.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = if (line.count { it == ':' } >= 2) {
                val p = line.split(':')
                listOf(p[0], p.getOrElse(2) { "" })            // ClamAV: hash:size:name
            } else {
                line.split(Regex("[\\s;,]+"), limit = 2)
            }
            val hash = parts[0].trim('"').lowercase()
            val name = parts.getOrNull(1)?.trim()?.trim('"')?.takeIf { it.isNotEmpty() }
            when {
                Hashing.isSha256(hash) -> out += Entry(hash, "sha256", name)
                Hashing.isMd5(hash) -> out += Entry(hash, "md5", name)
            }
        }
        return out
    }
}
