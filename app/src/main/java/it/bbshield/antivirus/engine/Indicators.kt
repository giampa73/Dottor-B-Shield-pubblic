package it.bbshield.antivirus.engine

/**
 * Indicatori di app spia ("stalkerware") pubblicati dall'associazione Echap
 * (github.com/AssoEchap/stalkerware-indicators): per ogni famiglia, nomi di pacchetto,
 * certificati di firma e server di comando. Sono dati attuali e precisi, perché
 * identificano l'app da chi l'ha firmata e non da stringhe generiche.
 */
class Indicators(
    val families: Int,
    /** nome del pacchetto → famiglia */
    val packages: Map<String, String>,
    /** SHA-1 del certificato (maiuscolo) → famiglia */
    val certificates: Map<String, String>,
    /** famiglia → domini dei server di comando */
    val domains: Map<String, List<String>>,
) {
    val domainCount: Int get() = domains.values.sumOf { it.size }

    /** Regole per il motore a stringhe: l'app contiene l'indirizzo di un server usato da un'app spia. */
    fun domainRules(): String = buildString {
        var n = 0
        for ((family, list) in domains) {
            val safe = family.replace(Regex("[^A-Za-z0-9 ._-]"), "")
            append("rule ind_${n++} { meta: display_name = \"Stalkerware.$safe${IndicatorEngine.SERVER_SUFFIX}\" ")
            append("description = \"Contiene l'indirizzo di un server usato dall'app spia $safe\" strings: ")
            list.forEachIndexed { i, d -> append("\$d$i = \"$d\" ") }
            append("condition: any of them }\n")
        }
    }

    companion object {
        /** Legge il file ioc.yaml (struttura regolare: non serve un interprete YAML completo). */
        fun parse(yaml: String): Indicators {
            val packages = HashMap<String, String>()
            val certs = HashMap<String, String>()
            val domains = LinkedHashMap<String, MutableList<String>>()
            var families = 0
            var family = ""
            var section = ""
            for (raw in yaml.lineSequence()) {
                val line = raw.trimEnd()
                when {
                    line.startsWith("- name:") -> {
                        family = line.substringAfter(':').trim().trim('"', '\''); families++; section = ""
                    }
                    line.startsWith("    - ") -> {                       // elementi di c2.domains / c2.ips
                        val v = line.substring(6).trim().trim('"', '\'').lowercase()
                        // Solo domini abbastanza lunghi da essere specifici (niente indirizzi IP né nomi cortissimi).
                        if (section == "c2.domains" && v.length >= 10 && '.' in v && v.none { it == '"' || it == '\\' || it.isWhitespace() }) {
                            domains.getOrPut(family) { ArrayList() } += v
                        }
                    }
                    line.startsWith("    ") && line.endsWith(":") -> section = "c2." + line.trim().dropLast(1)
                    line.startsWith("  - ") -> {
                        val v = line.substring(4).trim().trim('"', '\'')
                        when (section) {
                            "packages" -> if ('.' in v) packages[v] = family
                            "certificates" -> if (v.length == 40) certs[v.uppercase()] = family
                        }
                    }
                    line.startsWith("  ") && line.contains(':') -> section = line.trim().substringBefore(':')
                }
            }
            return Indicators(families, packages, certs, domains)
        }
    }
}

/** Riconosce le app spia note dal certificato di firma (prova forte) o dal nome del pacchetto. */
class IndicatorEngine(private val ind: Indicators) : ScanEngine {
    override val name = "Indicatori di app spia"

    override fun scan(subject: ScanSubject): List<Detection> {
        val m = subject.metadata ?: return emptyList()
        val byCert = m.certSha1.firstNotNullOfOrNull { ind.certificates[it.uppercase()] }
        if (byCert != null) {
            return listOf(
                Detection(
                    "Indicatori", "Stalkerware.$byCert",
                    "App spia nota ($byCert): è firmata con un certificato usato da questa famiglia.",
                    SOURCE, Severity.MALWARE,
                )
            )
        }
        val byPackage = ind.packages[m.packageName] ?: return emptyList()
        return listOf(
            Detection(
                "Indicatori", "Stalkerware.$byPackage",
                "Il nome del pacchetto (${m.packageName}) è quello dell'app spia $byPackage. La firma non corrisponde a quelle note: verifica.",
                SOURCE, Severity.SUSPICIOUS,
            )
        )
    }

    companion object {
        const val SOURCE = "Echap stalkerware-indicators"
        const val SERVER_SUFFIX = " (server)"

        /**
         * L'indirizzo di un server di app spia dentro un'app è un indizio solo se l'app può davvero
         * spiare (accessibilità, notifiche, SMS, amministratore del dispositivo). Altrimenti è quasi
         * sempre un elenco di siti da bloccare: browser con blocco pubblicità, filtri, app di sicurezza.
         */
        fun plausible(d: Detection, m: AppMetadata?): Boolean =
            !(d.engine == "Indicatori" && d.name.endsWith(SERVER_SUFFIX)) || (m != null && RiskEngine.score(m).core)
    }
}
