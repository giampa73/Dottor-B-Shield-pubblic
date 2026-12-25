package it.bbshield.antivirus.engine.links

/**
 * Segnale di truffa senza elenchi: il link usa il nome di un ente o marchio spesso imitato
 * negli SMS truffa italiani (Poste, INPS, banche, corrieri...) ma NON appartiene ai suoi domini
 * ufficiali. Es. "poste-it-rimborso.info" o "inps.verifica-pratica.com".
 * È un indizio, non una prova: il risultato è "sospetto".
 */
object BrandHeuristic {

    class Brand(val name: String, val tokens: Set<String>, val official: Set<String>)

    val BRANDS = listOf(
        Brand("Poste Italiane", setOf("poste", "posteitaliane", "postepay", "bancoposta", "posteinfo"),
            setOf("poste.it", "posteitaliane.it", "postepay.it", "bancoposta.it")),
        Brand("INPS", setOf("inps"), setOf("inps.it")),
        Brand("Agenzia delle Entrate", setOf("agenziaentrate", "agenziadelleentrate"), setOf("agenziaentrate.gov.it", "agenziaentrate.it", "gov.it")),
        Brand("Intesa Sanpaolo", setOf("intesasanpaolo", "intesa"), setOf("intesasanpaolo.com", "intesasanpaolo.it", "isybank.com")),
        Brand("UniCredit", setOf("unicredit"), setOf("unicredit.it", "unicredit.eu", "unicreditgroup.eu")),
        Brand("PayPal", setOf("paypal"), setOf("paypal.com", "paypal.it", "paypal.me", "paypalobjects.com")),
        Brand("Nexi", setOf("nexi"), setOf("nexi.it", "nexigroup.com")),
        Brand("BRT", setOf("brt", "bartolini"), setOf("brt.it", "mybrt.it")),
        Brand("Telepass", setOf("telepass"), setOf("telepass.com", "telepass.it")),
        Brand("Amazon", setOf("amazon"), setOf("amazon.it", "amazon.com", "amazon.de", "amazon.fr", "amazon.es", "amazon.co.uk", "amazon.eu")),
    )

    /** Domini di secondo livello "composti" in cui il dominio registrabile ha tre etichette (es. agenziaentrate.gov.it). */
    private val SECOND_LEVEL = setOf("gov.it", "co.uk", "com.br", "com.au", "co.jp", "edu.it")

    fun registrable(host: String): String {
        val l = host.split('.')
        if (l.size <= 2) return host
        val last2 = l.takeLast(2).joinToString(".")
        return if (last2 in SECOND_LEVEL && l.size >= 3) l.takeLast(3).joinToString(".") else last2
    }

    /** Il marchio imitato, oppure null se il link è ufficiale o non usa marchi noti. */
    fun impersonated(host: String): Brand? {
        if (LinkTools.isIp(host)) return null
        val reg = registrable(host)
        // Si guardano tutte le parti del nome tranne il dominio di primo livello, divise su '.', '-' e cifre.
        val tokens = host.removeSuffix("." + host.substringAfterLast('.'))
            .split('.', '-', '_').flatMap { it.split(Regex("\\d+")) }.filter { it.isNotEmpty() }.toSet()
        for (b in BRANDS) {
            if (tokens.none { it in b.tokens }) continue
            if (b.official.any { reg == it || host == it || host.endsWith(".$it") }) return null
            return b
        }
        return null
    }
}
