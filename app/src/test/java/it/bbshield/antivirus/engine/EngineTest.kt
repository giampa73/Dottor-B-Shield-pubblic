package it.bbshield.antivirus.engine

import it.bbshield.antivirus.engine.yara.YaraEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Test del motore (puro JVM): in Android Studio, tasto destro sulla cartella test → Run. */
class EngineTest {

    private fun subject(bytes: ByteArray, meta: AppMetadata? = null) =
        ScanSubject("t", "t", bytes.size.toLong(), "0".repeat(64), "0".repeat(32), meta) {
            sequenceOf(ContentBlock("x", bytes))
        }

    private fun hits(engine: YaraEngine, s: ScanSubject) = engine.scan(s).map { it.name }.toSet()

    private val rules = YaraEngine.compile(listOf("test.yar" to """
        rule txt { strings: ${'$'}a = "Hello" condition: ${'$'}a }
        rule nc { strings: ${'$'}a = "SECRET" nocase condition: ${'$'}a }
        rule fw { strings: ${'$'}a = "cat" fullword condition: ${'$'}a }
        rule wd { strings: ${'$'}a = "AB" wide condition: ${'$'}a }
        rule hx { strings: ${'$'}a = { 4D 5A ?? 00 [1-2] FF } condition: ${'$'}a }
        rule re { strings: ${'$'}a = /http:\/\/[a-z]+\.evil/ condition: ${'$'}a }
        rule cnt { strings: ${'$'}a = "zz" condition: #a >= 3 }
        rule two { strings: ${'$'}s1 = "one" ${'$'}s2 = "two" ${'$'}s3 = "three" condition: 2 of (${'$'}s*) }
        rule allof { strings: ${'$'}s1 = "one" ${'$'}s2 = "nine" condition: all of them }
        private rule base { strings: ${'$'}a = "one" condition: ${'$'}a }
        rule ref { condition: base and filesize < 1MB }
        rule perm { condition: androguard.permission(/SEND_SMS/) and androguard.package_name("com.bad.app") }
        rule cert { condition: androguard.certificate.sha1("219D542F901D8DB85C729B0F7AE32410096077CB") }
        rule url { condition: androguard.url("Evil.example.com") }
        rule unsupported1 { strings: ${'$'}a = "x" condition: ${'$'}a at 5 }
        rule unsupported2 { condition: pe.number_of_sections > 1 }
        rule after_bad { strings: ${'$'}a = "Hello" condition: ${'$'}a }
    """.trimIndent()), minWeight = 0)

    private val sample = "xx Hello secret the cat A\u0000B\u0000 one two zz zz zz http://www.evil.com"
        .toByteArray(Charsets.ISO_8859_1) + byteArrayOf(0x4D, 0x5A, 0x11, 0x00, 0x22, 0x33, 0xFF.toByte())

    @Test fun stringsAndModifiers() {
        val n = hits(rules, subject(sample))
        for (r in listOf("txt", "nc", "fw", "wd", "hx", "re", "cnt", "two", "ref", "after_bad")) {
            assertTrue("la regola $r doveva scattare", r in n)
        }
        assertFalse("allof" in n)
        assertFalse("le regole private non si riportano", "base" in n)
    }

    @Test fun nocaseWithoutCopy() {
        val eng = YaraEngine.compile(listOf("n.yar" to """
            rule up { strings: ${'$'}a = "PaYLoad" nocase condition: ${'$'}a }
            rule mix { strings: ${'$'}a = "Zq9-X" nocase fullword condition: ${'$'}a }
            rule cs { strings: ${'$'}a = "Exact" condition: ${'$'}a }
        """.trimIndent()), minWeight = 0)
        assertEquals(setOf("up", "mix"), hits(eng, subject("..PAYLOAD.. zQ9-x exact".toByteArray())))
        assertEquals(setOf("up", "cs"), hits(eng, subject("payload Exact zq9-xy".toByteArray())))
        assertTrue(hits(eng, subject("pay load ZQ9 X".toByteArray())).isEmpty())
    }

    @Test fun speedOn32MB() {
        val rnd = java.util.Random(7)
        val big = ByteArray(32 shl 20).also { rnd.nextBytes(it) }
        "Hello secret".toByteArray().copyInto(big, 1000)
        val t = System.nanoTime()
        val n = hits(rules, subject(big))
        val ms = (System.nanoTime() - t) / 1_000_000
        println("Scansione di 32 MB: $ms ms")
        assertTrue("txt" in n && "nc" in n)
    }

    @Test fun fullwordDoesNotMatchInsideWords() {
        assertFalse("fw" in hits(rules, subject("concatenate".toByteArray())))
    }

    @Test fun unsupportedRulesAreSkippedIndividually() {
        val skipped = rules.report.single().skipped.map { it.first }
        assertEquals(listOf("unsupported1", "unsupported2"), skipped)
    }

    @Test fun androguardModule() {
        val meta = AppMetadata(
            "com.bad.app",
            permissions = listOf("android.permission.SEND_SMS"),
            certSha1 = listOf("219D542F901D8DB85C729B0F7AE32410096077CB"),
        )
        val n = hits(rules, subject("https://EVIL.example.com/x".toByteArray(), meta))
        assertTrue("perm" in n); assertTrue("cert" in n); assertTrue("url" in n)
        assertFalse("senza metadati androguard è falso", "perm" in hits(rules, subject(ByteArray(10))))
    }

    @Test fun tooGenericRulesAreDropped() {
        val eng = YaraEngine.compile(listOf("g.yar" to """
            rule generica { strings: ${'$'}a = "eval" ${'$'}b = "una stringa lunga e specifica" condition: any of them }
            rule specifica { strings: ${'$'}a = "eval" ${'$'}b = "una stringa lunga e specifica" condition: all of them }
            rule solo_sandbox { condition: cuckoo.network.dns_lookup(/x/) or androguard.url("dominio-cattivo.example") }
        """.trimIndent()))
        assertEquals(setOf("specifica", "solo_sandbox"), eng.ruleNames)
        assertEquals("generica", eng.report.single().skipped.single().first)
    }

    @Test fun metadataOnlyRulesSkipTrustedSources() {
        val eng = YaraEngine.compile(listOf("f.yar" to """
            rule finta_app { condition: androguard.app_name("Facebook") and not androguard.certificate.sha1("A0E980408030C669BCEB38FEFEC9527BE6C3DDD0") }
            rule con_contenuto { strings: ${'$'}a = "stringa-malevola-di-prova" condition: androguard.app_name("Facebook") and ${'$'}a }
        """.trimIndent()))
        val data = "xx stringa-malevola-di-prova xx".toByteArray()
        val daStore = AppMetadata("com.facebook.katana", "Facebook", installer = "com.android.vending", trustedSource = true)
        val aMano = AppMetadata("com.facebook.katana", "Facebook")
        assertEquals(setOf("con_contenuto"), hits(eng, subject(data, daStore)))
        assertEquals(setOf("finta_app", "con_contenuto"), hits(eng, subject(data, aMano)))
        assertEquals(1, eng.metadataOnlyCount)
    }

    @Test fun fileTypeChecks() {
        val eng = YaraEngine.compile(listOf("m.yar" to """
            rule in_un_dex { strings: ${'$'}a = "stringa-abbastanza-lunga" condition: uint32be(0) == 0x6465780a and filesize < 1KB and ${'$'}a }
            rule in_un_exe { strings: ${'$'}a = "stringa-abbastanza-lunga" condition: uint16(0) == 0x5a4d and ${'$'}a }
            rule a_inizio_file { strings: ${'$'}d = "dex" ${'$'}a = "stringa-abbastanza-lunga" condition: ${'$'}d at 0 and ${'$'}a }
        """.trimIndent()))
        val dex = "dex\n035 stringa-abbastanza-lunga".toByteArray() + ByteArray(5000)
        assertEquals(setOf("in_un_dex", "a_inizio_file"), hits(eng, subject(dex)))
        assertEquals(emptySet<String>(), hits(eng, subject("xx dex stringa-abbastanza-lunga".toByteArray())))
    }

    @Test fun stalkerwareIndicators() {
        val ind = Indicators.parse("""
            - name: SpiaUno
              type: stalkerware
              packages:
              - com.spia.uno
              certificates:
              - 31A6ECECD97CF39BC4126B8745CD94A7C30BF81C
              websites:
              - spiauno.example
              c2:
                ips:
                - 69.64.74.239
                domains:
                - comando.spiauno.example
                - a.bz
        """.trimIndent())
        assertEquals(1, ind.families); assertEquals(1, ind.domainCount)
        val eng = IndicatorEngine(ind)
        val firmata = eng.scan(subject(ByteArray(1), AppMetadata("altro.nome", certSha1 = listOf("31a6ececd97cf39bc4126b8745cd94a7c30bf81c")))).single()
        assertEquals(Severity.MALWARE, firmata.severity)
        assertEquals(Severity.SUSPICIOUS, eng.scan(subject(ByteArray(1), AppMetadata("com.spia.uno"))).single().severity)
        assertTrue(eng.scan(subject(ByteArray(1), AppMetadata("com.app.normale"))).isEmpty())
        val rules = YaraEngine.compile(listOf("indicatori.yar" to ind.domainRules()))
        val det = rules.scan(subject("https://comando.spiauno.example/x".toByteArray())).single()
        assertEquals("Indicatori", det.engine); assertEquals("Stalkerware.SpiaUno (server)", det.name)
        assertTrue(det.description.contains("comando.spiauno.example"))
        // Un browser con blocco pubblicità contiene l'elenco dei siti da bloccare: senza capacità di spiare non conta.
        assertFalse(IndicatorEngine.plausible(det, AppMetadata("com.browser.adblock", permissions = listOf("android.permission.INTERNET"))))
        assertTrue(IndicatorEngine.plausible(det, AppMetadata("com.spia", permissions = listOf("android.permission.READ_SMS"))))
        assertFalse(IndicatorEngine.plausible(det, null))
    }

    @Test fun riskScoreOnlyForSideloadedApps() {
        val p = "android.permission."
        val trojan = AppMetadata(
            "com.finta.banca",
            permissions = listOf("READ_SMS", "SYSTEM_ALERT_WINDOW", "RECEIVE_BOOT_COMPLETED", "REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES").map { p + it },
            servicePermissions = listOf(p + "BIND_ACCESSIBILITY_SERVICE"),
        )
        val risk = RiskEngine()
        assertEquals(RiskEngine.NAME, risk.scan(subject(ByteArray(1), trojan)).single().name)
        assertTrue(risk.scan(subject(ByteArray(1), trojan.copy(trustedSource = true))).isEmpty())
        // Tanti permessi "minori" ma nessuna capacità chiave: non segnalata.
        val normale = AppMetadata("com.app.normale", permissions = listOf("SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "RECORD_AUDIO", "READ_CONTACTS", "RECEIVE_BOOT_COMPLETED", "QUERY_ALL_PACKAGES", "READ_CALL_LOG", "SEND_SMS", "PACKAGE_USAGE_STATS", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS").map { p + it })
        assertTrue(risk.scan(subject(ByteArray(1), normale)).isEmpty())
    }

    @Test fun yaraForgeSelectsAndroidRules() {
        val text = """
            rule VENDOR_Android_Spia { strings: ${'$'}a = "abc" condition: ${'$'}a }
            rule VENDOR_Win_Roba { strings: ${'$'}a = "Android 10" condition: uint16(0) == 0x5a4d and ${'$'}a }
            rule VENDOR_Trojan_And_Altro { strings: ${'$'}a = "abc" condition: ${'$'}a }
            rule VENDOR_Download_And_Execute { strings: ${'$'}a = "abc" condition: ${'$'}a }
        """.trimIndent()
        val names = Regex("rule (\\w+)").findAll(it.bbshield.antivirus.engine.yara.YaraForge.androidRules(text)).map { it.groupValues[1] }.toList()
        assertEquals(listOf("VENDOR_Android_Spia", "VENDOR_Trojan_And_Altro"), names)
    }

    @Test fun bazaarArchiveKeepsOnlyApks() {
        val h1 = "a".repeat(64); val h2 = "B".repeat(64); val h3 = "c".repeat(64)
        val csv = """
            ################################################################
            # MalwareBazaar full malware samples dump (CSV)                #
            ################################################################
            #
            # "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"
            "2024-01-01 10:00:00", "$h1", "m", "s", "rep", "app, con \"virgola\".apk", "apk", "application/zip", "FamigliaUno", "n/a", "10.0", "n/a", "x", "y"
            "2024-01-01 10:00:01", "$h2", "m", "s", "rep", "senza.apk", "APK", "application/zip", "n/a", "n/a", "n/a", "n/a", "x", "y"
            "2024-01-01 10:00:02", "$h3", "m", "s", "rep", "prog.exe", "exe", "application/x-dosexec", "Altro", "n/a", "n/a", "n/a", "x", "y"
            riga rovinata
        """.trimIndent()
        fun run(input: java.io.InputStream): Pair<List<String>, it.bbshield.antivirus.net.BazaarArchive.Stats> {
            val found = ArrayList<String>()
            val st = it.bbshield.antivirus.net.BazaarArchive.read(input) { sha, sig -> found += "$sha:$sig" }
            return found to st
        }
        val (plain, st) = run(csv.byteInputStream())
        assertEquals(listOf("$h1:FamigliaUno", "${h2.lowercase()}:null"), plain)
        assertEquals(3L, st.samples); assertEquals(2L, st.apks); assertEquals(1L, st.badLines)
        // Lo stesso contenuto dentro uno zip, come viene distribuito l'archivio completo.
        val zip = java.io.ByteArrayOutputStream()
        ZipOutputStream(zip).use { z -> z.putNextEntry(ZipEntry("full.csv")); z.write(csv.toByteArray()); z.closeEntry() }
        assertEquals(plain, run(zip.toByteArray().inputStream()).first)
    }

    @Test fun linkExtraction() {
        val t = it.bbshield.antivirus.engine.links.LinkTools
        assertEquals(listOf("http://poste-it-verifica.info/accesso"),
            t.extractUrls("Il tuo conto è sospeso. Verifica su poste-it-verifica.info/accesso entro 24h."))
        assertEquals(listOf("https://esempio.com/a?b=1"), t.extractUrls("Vai qui: https://esempio.com/a?b=1)."))
        assertEquals(listOf("www.poste.it"), t.extractUrls("Scrivimi a mario.rossi@gmail.com oppure guarda www.poste.it, la foto è in foto.jpg"))
        assertEquals("esempio.com/a/b?x=1", t.normalize("HTTPS://WWW.Esempio.com:443/a/b/?x=1#frammento".replace("/?", "?")))
        assertEquals(listOf("a.b.esempio.it", "b.esempio.it", "esempio.it"), t.hostAndParents("a.b.esempio.it"))
    }

    @Test fun linkCheckerUsesListsAndBrands() {
        val dir = java.nio.file.Files.createTempDirectory("link").toFile()
        val links = it.bbshield.antivirus.engine.links.LinkTools
        // Elenco di domini: una voce normale, una piattaforma con molti sottodomini, un dominio protetto.
        val list = buildString {
            append("truffa-esempio.com\nsites.google.com\nhosting-condiviso.net\n")
            repeat(25) { append("sito$it.hosting-condiviso.net\n") }
        }
        val d = File(dir, "d.bin")
        val r = it.bbshield.antivirus.engine.links.DomainListBuilder.build(list.reader().buffered(), d)
        assertEquals(1, r.removedPlatforms); assertEquals(1, r.removedProtected)
        val u = File(dir, "u.bin"); val h = File(dir, "h.bin")
        it.bbshield.antivirus.engine.links.UrlListBuilder.build(
            "https://sito-violato.it/wp/login.php\nhttps://falso-login.pages.dev/x\n".reader().buffered(), u, h, csv = false)
        val c = it.bbshield.antivirus.engine.links.LinkChecker(
            mapOf("Elenco" to it.bbshield.antivirus.engine.links.HashSetFile.open(d), "Piattaforme" to it.bbshield.antivirus.engine.links.HashSetFile.open(h)),
            mapOf("Link" to it.bbshield.antivirus.engine.links.HashSetFile.open(u)),
        )
        assertTrue(c.check("http://login.truffa-esempio.com/a")!!.malicious)
        assertTrue(c.check("https://sito-violato.it/wp/login.php?id=99")!!.malicious)
        assertNull(c.check("https://sito-violato.it/"))                       // il sito violato in sé non è bloccato
        assertTrue(c.check("https://falso-login.pages.dev/altra-pagina")!!.malicious)
        assertNull(c.check("https://altro.pages.dev/"))
        assertTrue(c.check("https://sito3.hosting-condiviso.net/")!!.malicious) // il sottodominio elencato resta
        assertNull(c.check("https://altro.hosting-condiviso.net/"))           // ma la piattaforma intera è esclusa
        assertNull(c.check("https://sites.google.com/view/scuola"))
        val brand = c.check("https://inps-rimborso.verifica-pratica.com/r")!!
        assertFalse(brand.malicious)
        assertNull(c.check("https://servizi2.inps.it/servizi"))
        assertNull(c.check("https://iampe.agenziaentrate.gov.it/sam"))
        assertNull(c.check("https://www.imposte.it/"))
        assertEquals(links.extractUrls("x").size, 0)
    }

    @Test fun phishingDatabaseParts() {
        val db = it.bbshield.antivirus.net.PhishingDatabase
        // La fonte ripete la prima parte; i nomi con percorsi o indirizzi vengono ignorati.
        val parts = db.parseManifest("elenco1.txt\nelenco1.txt\nelenco2.txt\n../altro.txt\nhttps://x.it/a.txt\n")
        assertEquals(listOf("elenco1.txt", "elenco2.txt"), parts)
        assertTrue(runCatching { db.parseManifest("404: Not Found") }.isFailure)
        // La prima parte non finisce con un a capo: i due domini non devono fondersi.
        val data = mapOf("elenco1.txt" to "a.it\nb.it", "elenco2.txt" to "c.it\n")
        val lines = db.concat(parts) { data.getValue(it).byteInputStream() }.bufferedReader().readLines().filter { it.isNotEmpty() }
        assertEquals(listOf("a.it", "b.it", "c.it"), lines)
        // Se una parte manca, la lettura fallisce invece di dare un elenco incompleto.
        assertTrue(runCatching {
            db.concat(parts) { if (it == "elenco2.txt") throw java.io.IOException("404") else "a.it".byteInputStream() }.bufferedReader().readLines()
        }.isFailure)
    }

    @Test fun regexAtoms() {
        fun atom(r: String) = YaraEngine.literalAtom(r)?.let { String(it, Charsets.ISO_8859_1) }
        assertEquals("s.cloudsota.com", atom("s\\.cloudsota\\.com"))
        assertEquals("abcd", atom("abcdx?yz"))
        assertNull(atom("abc|def"))
        assertNull(atom("(?i)abcdef"))
    }

    @Test fun apkExtractionAndDetection() {
        val apk = File.createTempFile("test", ".apk")
        ZipOutputStream(FileOutputStream(apk)).use { z ->
            z.putNextEntry(ZipEntry("res/icon.png")); z.write(ByteArray(10)); z.closeEntry()
            z.putNextEntry(ZipEntry("classes.dex")); z.write("dex\n035 Lcom/evil/Payload; ".toByteArray()); z.closeEntry()
        }
        val eng = YaraEngine.compile(listOf("p.yar" to "rule payload { strings: \$a = \"Lcom/evil/Payload;\" condition: \$a }"))
        assertEquals(listOf("classes.dex"), ContentExtractor.blocks(apk).map { it.name }.toList())
        val d = Hashing.digest(apk)
        val s = ScanSubject("a", "a", apk.length(), d.sha256, d.md5, null) { ContentExtractor.blocks(apk) }
        assertTrue("payload" in hits(eng, s))
        val hash = HashEngine { sha, _ -> if (sha == d.sha256) HashHit("Android/Test", "test") else null }
        assertEquals(Severity.MALWARE, hash.scan(s).single().severity)
        apk.delete()
    }

    @Test fun hashListFormats() {
        val e = HashListParser.parse("""
            # commento
            094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d
            094FD325049B8A9CF6D3E5EF2A6D4CC6A567D7D49C35F8BB8DD9E3C6ACF3D78E Android.Spy
            44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature
            non-un-hash
        """.trimIndent())
        assertEquals(3, e.size)
        assertEquals("Android.Spy", e[1].name)
        assertEquals("md5", e[2].type)
        assertEquals("Eicar-Test-Signature", e[2].name)
    }
}
