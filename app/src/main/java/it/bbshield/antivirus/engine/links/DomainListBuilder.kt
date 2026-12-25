package it.bbshield.antivirus.engine.links

import java.io.BufferedReader
import java.io.File

/**
 * Costruisce l'insieme dei domini malevoli da un elenco (un dominio per riga, anche in formato
 * "0.0.0.0 dominio" o "||dominio^"), togliendo ciò che causerebbe falsi allarmi:
 *  - i domini legittimi molto usati (PROTECTED), che a volte finiscono negli elenchi;
 *  - le piattaforme condivise: una voce che ha a sua volta molte voci sotto di sé (es. un servizio
 *    di hosting che compare insieme a migliaia di suoi sottodomini) viene tolta, altrimenti
 *    bloccherebbe anche tutti i siti legittimi ospitati lì.
 */
object DomainListBuilder {

    class Result(val kept: Int, val removedPlatforms: Int, val removedProtected: Int)

    const val PLATFORM_THRESHOLD = 20

    /** Domini legittimi che non vanno mai segnalati per intero (si confronta solo l'host preciso dei siti ospitati). */
    val PROTECTED: Set<String> = setOf(
        "google.com", "google.it", "sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "goo.gl",
        "youtube.com", "youtu.be", "facebook.com", "fb.me", "instagram.com", "whatsapp.com", "wa.me", "t.me", "telegram.org",
        "microsoft.com", "live.com", "office.com", "sharepoint.com", "onedrive.live.com", "1drv.ms", "apple.com", "icloud.com",
        "amazon.com", "amazon.it", "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "github.com", "github.io",
        "githubusercontent.com", "raw.githubusercontent.com", "gitlab.io", "bitbucket.io", "dropbox.com", "wetransfer.com",
        "mega.nz", "bit.ly", "tinyurl.com", "linktr.ee", "canva.com", "notion.site", "typeform.com", "jotform.com",
        "dweb.link", "ipfs.io", "cloudflare-ipfs.com", "pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com",
        "appspot.com", "vercel.app", "netlify.app", "herokuapp.com", "glitch.me", "webflow.io", "weebly.com",
        "weeblysite.com", "wixsite.com", "blogspot.com", "000webhostapp.com", "godaddysites.com", "square.site",
        "gitbook.io", "duckdns.org", "ngrok.io", "ngrok-free.app", "azurewebsites.net", "blob.core.windows.net",
        "poste.it", "posteitaliane.it", "inps.it", "gov.it", "agenziaentrate.gov.it",
    )

    private val DOMAIN = Regex("^[a-z0-9.-]+\\.[a-z0-9-]{2,}$")

    /** Estrae il dominio da una riga di elenco, nei formati più comuni. */
    fun parseLine(raw: String): String? {
        var s = raw.trim()
        if (s.isEmpty() || s.startsWith("#") || s.startsWith("!")) return null
        s = s.substringBefore('#').trim()
        if (s.startsWith("||")) s = s.removePrefix("||").substringBefore('^')
        val parts = s.split(Regex("\\s+"))
        s = if (parts.size >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1")) parts[1] else parts[0]
        s = s.lowercase().trimEnd('.').removePrefix("*.")
        if (s.contains("://")) s = LinkTools.host(s) ?: return null
        if (s == "localhost" || !DOMAIN.matches(s)) return null
        return s
    }

    fun build(reader: BufferedReader, out: File, extra: LongArray = LongArray(0)): Result {
        val entries = LongList(1 shl 16)
        val parents = LongList(1 shl 16)
        val protectedHashes = PROTECTED.map { LinkTools.fnv64(it) }.toHashSet()
        var removedProtected = 0
        while (true) {
            val line = reader.readLine() ?: break
            val d = parseLine(line) ?: continue
            val h = LinkTools.fnv64(d)
            if (h in protectedHashes) { removedProtected++; continue }
            entries.add(h)
            val all = LinkTools.hostAndParents(d)
            for (i in 1 until all.size) parents.add(LinkTools.fnv64(all[i]))
        }
        for (h in extra) entries.add(h)
        // Voci che compaiono come "genitore" di almeno PLATFORM_THRESHOLD altre voci: piattaforme condivise.
        val e = entries.data.copyOf(entries.size).also { it.sort() }
        val p = parents.data.copyOf(parents.size).also { it.sort() }
        val platforms = HashSet<Long>()
        var i = 0
        while (i < p.size) {
            var j = i
            while (j < p.size && p[j] == p[i]) j++
            if (j - i >= PLATFORM_THRESHOLD && e.binarySearch(p[i]) >= 0) platforms += p[i]
            i = j
        }
        var n = 0
        for (k in e.indices) if (e[k] !in platforms && (k == 0 || e[k] != e[k - 1])) e[n++] = e[k]
        HashSetFile.write(out, e, n)
        return Result(n, platforms.size, removedProtected)
    }
}
