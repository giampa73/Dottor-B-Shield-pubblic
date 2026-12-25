package it.bbshield.antivirus.engine

/**
 * Punteggio di rischio per le app installate fuori dagli store ufficiali.
 * Non usa firme: valuta le capacità che l'app chiede. Trojan bancari e app spia hanno
 * profili tipici (accessibilità, lettura SMS o notifiche, sovrapposizione, icona nascosta),
 * quindi questo controllo coglie anche minacce nuove, non ancora catalogate.
 * Non è una prova: anche app legittime molto potenti possono superare la soglia.
 */
class RiskEngine(private val threshold: Int = DEFAULT_THRESHOLD) : ScanEngine {
    override val name = "Punteggio di rischio"

    class Score(val total: Int, val core: Boolean, val reasons: List<String>)

    override fun scan(subject: ScanSubject): List<Detection> {
        val m = subject.metadata ?: return emptyList()
        if (m.trustedSource) return emptyList()
        val s = score(m)
        if (!s.core || s.total < threshold) return emptyList()
        return listOf(
            Detection(
                "Rischio", NAME,
                "Installata fuori dagli store e con capacità tipiche del malware bancario e delle app spia (punteggio ${s.total}, soglia $threshold): " +
                    s.reasons.joinToString(", ") + ". Non è una prova di malware: verifica da dove arriva.",
                "Analisi dei permessi", Severity.SUSPICIOUS,
            )
        )
    }

    companion object {
        const val NAME = "Profilo di rischio alto"
        const val DEFAULT_THRESHOLD = 10
        private const val P = "android.permission."

        fun score(m: AppMetadata): Score {
            var total = 0
            var core = false
            val reasons = ArrayList<String>()
            fun add(points: Int, reason: String, isCore: Boolean = false) {
                total += points; reasons += reason; if (isCore) core = true
            }
            val perms = m.permissions.toSet()
            fun has(p: String) = (P + p) in perms

            // Capacità "chiave": senza almeno una di queste l'app non viene segnalata.
            if ((P + "BIND_ACCESSIBILITY_SERVICE") in m.servicePermissions) add(4, "servizio di accessibilità (può leggere lo schermo e premere al posto tuo)", true)
            if ((P + "BIND_NOTIFICATION_LISTENER_SERVICE") in m.servicePermissions) add(3, "lettura delle notifiche", true)
            if ((P + "BIND_DEVICE_ADMIN") in m.receiverPermissions) add(3, "amministratore del dispositivo", true)
            if (has("READ_SMS") || has("RECEIVE_SMS")) add(3, "lettura degli SMS", true)

            if (!m.hasLauncherIcon) add(3, "nessuna icona nel menu delle app")
            if (has("SYSTEM_ALERT_WINDOW")) add(2, "sovrapposizione ad altre app")
            if (has("REQUEST_INSTALL_PACKAGES")) add(2, "installazione di altre app")
            if (has("SEND_SMS")) add(1, "invio di SMS")
            if (has("READ_CALL_LOG")) add(1, "registro chiamate")
            if (has("RECORD_AUDIO")) add(1, "microfono")
            if (has("READ_CONTACTS")) add(1, "contatti")
            if (has("ACCESS_BACKGROUND_LOCATION")) add(1, "posizione in background")
            if (has("RECEIVE_BOOT_COMPLETED")) add(1, "avvio automatico")
            if (has("REQUEST_IGNORE_BATTERY_OPTIMIZATIONS")) add(1, "esclusione dal risparmio batteria")
            if (has("QUERY_ALL_PACKAGES")) add(1, "elenco di tutte le app")
            if (has("PACKAGE_USAGE_STATS")) add(1, "statistiche d'uso delle app")
            return Score(total, core, reasons)
        }
    }
}
