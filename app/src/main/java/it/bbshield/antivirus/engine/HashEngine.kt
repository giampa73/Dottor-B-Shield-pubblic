package it.bbshield.antivirus.engine

data class HashHit(val name: String, val source: String)

/** Ricerca nel database locale delle firme hash (implementata da SignatureDb su Android). */
fun interface HashLookup {
    fun find(sha256: String, md5: String): HashHit?
}

/**
 * Motore a firme hash: confronta SHA-256/MD5 del file con gli hash di campioni
 * malware noti (MalwareBazaar e liste aggiuntive, anche in formato ClamAV .hsb/.hdb).
 * Nessun falso positivo, ma riconosce solo file identici a campioni già catalogati.
 */
class HashEngine(private val lookup: HashLookup) : ScanEngine {
    override val name = "Firme hash"

    override fun scan(subject: ScanSubject): List<Detection> {
        val hit = lookup.find(subject.sha256, subject.md5) ?: return emptyList()
        return listOf(
            Detection(
                engine = "Hash",
                name = hit.name,
                description = "Il file è identico a un campione malware catalogato (SHA-256 ${subject.sha256.take(16)}…).",
                source = hit.source,
                severity = Severity.MALWARE,
            )
        )
    }
}
