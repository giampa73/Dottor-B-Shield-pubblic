package it.bbshield.antivirus.engine.links

/** Funzioni di base per i link: estrazione dal testo, normalizzazione, impronte. */
object LinkTools {

    /**
     * Link con schema (http/https), con "www." oppure "nudi" come poste-verifica.info/rimborso,
     * molto usati negli SMS truffa. I domini nudi devono avere un dominio di primo livello di sole lettere.
     */
    private val URL_RE = Regex(
        "(?i)\\b(?:https?://[^\\s<>\"'«»]+|www\\.[^\\s<>\"'«»]+|(?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\\.)+[a-z]{2,24}(?:/[^\\s<>\"'«»]*)?)"
    )
    private val TRAILING = ".,;:!?)]}»\"'…"
    private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    /** Estensioni di file che, scritte "nude", sembrano domini ma non lo sono (es. foto.jpg). */
    private val NOT_TLD = setOf(
        "jpg", "jpeg", "png", "gif", "webp", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt",
        "mp3", "mp4", "mov", "avi", "zip", "rar", "apk", "exe", "html", "htm", "php", "js", "css", "json", "xml", "csv",
    )

    fun extractUrls(text: CharSequence, max: Int = 50): List<String> {
        val out = LinkedHashSet<String>()
        for (m in URL_RE.findAll(text)) {
            var u = m.value.trimEnd { it in TRAILING }
            if (u.isEmpty()) continue
            // Gli indirizzi email non sono link: "nome@dominio.it" viene scartato (sia "nome" sia "dominio.it").
            if (m.range.first > 0 && text[m.range.first - 1] == '@') continue
            if (m.range.last + 1 < text.length && text[m.range.last + 1] == '@') continue
            val host = host(u) ?: continue
            val hasScheme = u.startsWith("http", ignoreCase = true) || u.startsWith("www.", ignoreCase = true)
            if (!hasScheme) {
                val tld = host.substringAfterLast('.')
                if (tld in NOT_TLD || '.' !in host) continue
                u = "http://$u"
            }
            out += u
            if (out.size >= max) break
        }
        return out.toList()
    }

    /** Nome dell'host in minuscolo, senza porta, credenziali né punto finale. Null se non c'è. */
    fun host(url: String): String? {
        var s = url.trim()
        val scheme = s.indexOf("://")
        if (scheme in 1..10) s = s.substring(scheme + 3)
        val end = s.indexOfFirst { it == '/' || it == '?' || it == '#' }
        if (end >= 0) s = s.substring(0, end)
        s = s.substringAfterLast('@')
        if (s.startsWith("[")) return null // IPv6: non gestito
        s = s.substringBefore(':').trimEnd('.').lowercase()
        if (s.isEmpty() || s.length > 253 || s.any { !(it.isLetterOrDigit() || it == '.' || it == '-') }) return null
        return s
    }

    fun isIp(host: String) = IPV4.matches(host)

    /** Host e domini superiori con almeno due etichette: a.b.esempio.it → a.b.esempio.it, b.esempio.it, esempio.it */
    fun hostAndParents(host: String): List<String> {
        if (isIp(host)) return listOf(host)
        val labels = host.split('.')
        return (0..labels.size - 2).map { labels.subList(it, labels.size).joinToString(".") }
    }

    /**
     * Forma canonica di un link per il confronto con gli elenchi: senza schema, host in minuscolo
     * senza "www." e senza porta, senza frammento (#…) e senza "/" finale.
     */
    fun normalize(url: String): String? {
        val h = host(url) ?: return null
        var rest = url.trim()
        val scheme = rest.indexOf("://")
        if (scheme in 1..10) rest = rest.substring(scheme + 3)
        val slash = rest.indexOfFirst { it == '/' || it == '?' }
        rest = if (slash >= 0) rest.substring(slash) else ""
        rest = rest.substringBefore('#').trimEnd('/')
        return h.removePrefix("www.") + rest
    }

    /** Impronta FNV-1a a 64 bit: gli elenchi sono salvati come impronte ordinate, compatte e veloci da cercare. */
    fun fnv64(s: String): Long {
        var h = -0x340d631b7bdddcdbL // 0xcbf29ce484222325
        for (c in s) {
            if (c.code < 0x80) {
                h = (h xor c.code.toLong()) * 0x100000001b3L
            } else {
                for (b in c.toString().toByteArray(Charsets.UTF_8)) h = (h xor (b.toLong() and 0xff)) * 0x100000001b3L
            }
        }
        return h
    }
}
