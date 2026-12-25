package it.bbshield.antivirus.net

import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.io.SequenceInputStream
import java.util.Enumeration

/**
 * Elenchi di Phishing.Database su GitHub (licenza MIT). Dall'autunno 2026 ogni elenco è una cartella
 * con un indice ("<elenco>.manifest.txt") e una o più parti numerate ("<elenco>1.txt", "<elenco>2.txt"…):
 * si legge l'indice e si scaricano le parti in fila, così il numero di parti può cambiare liberamente.
 */
object PhishingDatabase {

    const val ACTIVE = "phishing-domains-ACTIVE"
    const val NEW_TODAY = "phishing-domains-NEW-today"

    private const val BASE = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master"
    private const val MAX_PARTS = 50
    private val PART_NAME = Regex("^[A-Za-z0-9._-]+\\.txt$")

    /** Apre l'elenco completo come un unico testo. Se manca anche solo una parte la lettura fallisce. */
    fun open(list: String): InputStream {
        val parts = parseManifest(Http.get("$BASE/$list/$list.manifest.txt", 64 * 1024))
        return concat(parts) { Http.resumableStream("$BASE/$list/$it") }
    }

    /** Nomi delle parti, senza ripetizioni (la fonte elenca la prima parte due volte). */
    internal fun parseManifest(text: String): List<String> {
        val parts = text.lines().map { it.trim() }.filter { PART_NAME.matches(it) }.distinct()
        if (parts.isEmpty()) throw IOException("indice dell'elenco vuoto o non valido")
        if (parts.size > MAX_PARTS) throw IOException("indice dell'elenco con troppe parti (${parts.size})")
        return parts
    }

    /** Unisce le parti aprendole una alla volta, con un a capo in mezzo per non fondere due domini. */
    internal fun concat(parts: List<String>, open: (String) -> InputStream): InputStream {
        val streams = parts.asSequence()
            .flatMap { sequenceOf({ open(it) }, { ByteArrayInputStream(byteArrayOf('\n'.code.toByte())) }) }
            .iterator()
        return SequenceInputStream(object : Enumeration<InputStream> {
            override fun hasMoreElements() = streams.hasNext()
            override fun nextElement(): InputStream = streams.next()()
        })
    }
}
