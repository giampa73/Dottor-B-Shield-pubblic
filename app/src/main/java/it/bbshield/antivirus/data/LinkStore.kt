package it.bbshield.antivirus.data

import android.content.Context
import it.bbshield.antivirus.engine.links.HashSetFile
import it.bbshield.antivirus.engine.links.LinkChecker
import java.io.File

/** Elenchi di link e domini malevoli salvati sul dispositivo, e il controllore che li usa. */
class LinkStore(ctx: Context) {

    val dir = File(ctx.applicationContext.filesDir, "links").apply { mkdirs() }

    fun file(name: String) = File(dir, name)

    fun checker(): LinkChecker = synchronized(lock) {
        cached ?: LinkChecker(
            domainSets = linkedMapOf(
                "Phishing.Database" to HashSetFile.open(file(PHISHDB)),
                "Phishing.Database (ultimi arrivi)" to HashSetFile.open(file(PHISHDB_NEW)),
                "OpenPhish" to HashSetFile.open(file(OPENPHISH_HOSTS)),
            ),
            urlSets = linkedMapOf(
                "OpenPhish" to HashSetFile.open(file(OPENPHISH_URLS)),
                "URLhaus" to HashSetFile.open(file(URLHAUS_URLS)),
            ),
        ).also { cached = it }
    }

    companion object {
        const val PHISHDB = "phishdb.bin"
        const val PHISHDB_NEW = "phishdb-new.bin"
        const val OPENPHISH_URLS = "openphish-urls.bin"
        const val OPENPHISH_HOSTS = "openphish-hosts.bin"
        const val URLHAUS_URLS = "urlhaus-urls.bin"

        private val lock = Any()
        @Volatile private var cached: LinkChecker? = null

        fun invalidate() = synchronized(lock) { cached = null }
    }
}
