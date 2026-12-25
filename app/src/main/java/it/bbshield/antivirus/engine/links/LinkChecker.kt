package it.bbshield.antivirus.engine.links

/** Esito del controllo di un link. */
class LinkVerdict(
    val url: String,
    val host: String,
    /** true = presente in un elenco di link/domini malevoli; false = solo sospetto (indizio). */
    val malicious: Boolean,
    val reason: String,
    val source: String,
)

/**
 * Controlla i link contro gli elenchi scaricati (domini di phishing e link malevoli) e
 * contro l'imitazione dei marchi. Tutto avviene sul dispositivo: nessun link viene inviato fuori.
 */
class LinkChecker(
    /** Elenchi di domini: nome della fonte → insieme. */
    private val domainSets: Map<String, HashSetFile>,
    /** Elenchi di link completi (normalizzati): nome della fonte → insieme. */
    private val urlSets: Map<String, HashSetFile>,
    private val brandCheck: Boolean = true,
) {
    val domainCount: Int get() = domainSets.values.sumOf { it.size }
    val urlCount: Int get() = urlSets.values.sumOf { it.size }

    fun check(url: String): LinkVerdict? {
        val host = LinkTools.host(url) ?: return null
        val norm = LinkTools.normalize(url)
        if (norm != null) {
            val h = LinkTools.fnv64(norm)
            // Anche la forma senza parametri (?…), spesso aggiunti per rendere unico ogni link inviato.
            val h2 = if ('?' in norm) LinkTools.fnv64(norm.substringBefore('?').trimEnd('/')) else h
            for ((source, set) in urlSets) {
                if (set.contains(h) || set.contains(h2)) {
                    return LinkVerdict(url, host, true, "Il link è nell'elenco dei link malevoli di $source.", source)
                }
            }
        }
        val candidates = LinkTools.hostAndParents(host.removePrefix("www."))
        for ((source, set) in domainSets) {
            for (c in candidates) {
                if (set.contains(LinkTools.fnv64(c))) {
                    return LinkVerdict(url, host, true, "Il sito $c è nell'elenco dei domini di phishing di $source.", source)
                }
            }
        }
        if (brandCheck) {
            BrandHeuristic.impersonated(host)?.let { b ->
                return LinkVerdict(
                    url, host, false,
                    "Il link usa il nome di ${b.name} ma non porta a un suo sito ufficiale (${b.official.first()}). Tipico degli SMS truffa: non aprirlo.",
                    "Controllo dei marchi",
                )
            }
        }
        return null
    }

    /** Controlla tutti i link contenuti in un testo (SMS, messaggio, notifica). */
    fun checkText(text: CharSequence): List<LinkVerdict> = LinkTools.extractUrls(text).mapNotNull { check(it) }
}
