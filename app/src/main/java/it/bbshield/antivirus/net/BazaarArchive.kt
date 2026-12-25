package it.bbshield.antivirus.net

import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.util.zip.ZipInputStream

/**
 * Lettore dell'archivio completo di MalwareBazaar (esportazione CSV di tutti i campioni).
 * Tiene solo i campioni di tipo APK. Codice senza dipendenze Android, provabile sul PC.
 *
 * Formato atteso: righe di commento che iniziano con '#', una delle quali elenca le colonne;
 * poi una riga per campione con campi tra virgolette separati da virgola:
 * first_seen_utc, sha256_hash, md5_hash, sha1_hash, reporter, file_name, file_type_guess,
 * mime_type, signature, ...  Il file può arrivare compresso (zip) o in chiaro.
 */
object BazaarArchive {

    class Stats(var samples: Long = 0, var apks: Long = 0, var badLines: Long = 0)

    private val HEX64 = Regex("^[0-9a-fA-F]{64}$")

    fun read(input: InputStream, onApk: (sha256: String, signature: String?) -> Unit): Stats {
        val buffered = BufferedInputStream(input, 1 shl 16)
        buffered.mark(4)
        val b0 = buffered.read(); val b1 = buffered.read()
        buffered.reset()
        val text: InputStream = when {
            b0 == 'P'.code && b1 == 'K'.code ->
                ZipInputStream(buffered).also { it.nextEntry ?: throw java.io.IOException("archivio zip vuoto") }
            b0 == 0x1f && b1 == 0x8b -> java.util.zip.GZIPInputStream(buffered, 1 shl 16)
            else -> buffered
        }
        val reader = BufferedReader(InputStreamReader(text, Charsets.UTF_8), 1 shl 16)
        val stats = Stats()
        var iSha = 1; var iType = 6; var iSig = 8
        while (true) {
            val line = reader.readLine() ?: break
            if (line.isEmpty()) continue
            if (line.startsWith("#")) {
                // La riga di commento con i nomi delle colonne dice dove si trova ciascun campo.
                if ("sha256_hash" in line) {
                    val cols = split(line.trimStart('#', ' '))
                    cols.indexOf("sha256_hash").takeIf { it >= 0 }?.let { iSha = it }
                    cols.indexOf("file_type_guess").takeIf { it >= 0 }?.let { iType = it }
                    cols.indexOf("signature").takeIf { it >= 0 }?.let { iSig = it }
                }
                continue
            }
            val f = split(line)
            val sha = f.getOrNull(iSha)
            if (sha == null || !HEX64.matches(sha)) { stats.badLines++; continue }
            stats.samples++
            if (f.getOrNull(iType).equals("apk", ignoreCase = true)) {
                stats.apks++
                onApk(sha.lowercase(), f.getOrNull(iSig)?.takeIf { it.isNotBlank() && it != "n/a" && it != "null" })
            }
        }
        return stats
    }

    /** Divide una riga CSV con campi tra virgolette (le virgole dentro le virgolette non separano). */
    fun split(line: String): List<String> {
        val out = ArrayList<String>(16)
        val sb = StringBuilder()
        var quoted = false
        var i = 0
        while (i < line.length) {
            val c = line[i]
            when {
                quoted && c == '"' && i + 1 < line.length && line[i + 1] == '"' -> { sb.append('"'); i++ }
                c == '"' -> quoted = !quoted
                c == ',' && !quoted -> { out += sb.toString().trim(); sb.setLength(0) }
                else -> sb.append(c)
            }
            i++
        }
        out += sb.toString().trim()
        return out
    }
}
