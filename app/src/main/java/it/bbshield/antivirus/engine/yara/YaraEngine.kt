package it.bbshield.antivirus.engine.yara

import it.bbshield.antivirus.engine.AppMetadata
import it.bbshield.antivirus.engine.Detection
import it.bbshield.antivirus.engine.ScanEngine
import it.bbshield.antivirus.engine.ScanSubject
import it.bbshield.antivirus.engine.Severity
import java.util.regex.Pattern

/**
 * Motore YARA leggero. Le regole di tutti i file vengono compilate insieme:
 * ogni stringa diventa uno "slot" globale; le stringhe letterali finiscono in due
 * automi Aho-Corasick (sensibile/insensibile alle maiuscole), le altre in regex.
 * Ogni blocco di contenuto viene letto una volta sola e poi scartato.
 */
class YaraEngine private constructor(
    private val rules: List<CompiledRule>,
    private val slotCount: Int,
    private val csLits: List<Lit>,
    private val ciLits: List<Lit>,
    private val acCS: AhoCorasick,
    private val acCI: AhoCorasick,
    private val regexes: List<Rx>,
    val report: List<LoadReport>,
) : ScanEngine {

    override val name = "Regole YARA"

    val ruleCount: Int get() = rules.count { !it.isPrivate }

    /** Stringhe eseguite come espressioni regolari, e quante di queste senza "pezzo fisso" (più lente). */
    val regexCount: Int get() = regexes.size
    val regexWithoutAtom: Int get() = regexes.count { !it.hasAtom }

    val metadataOnlyCount: Int get() = rules.count { !it.isPrivate && it.metadataOnly }

    /** Nomi delle regole attive (escluse le private). */
    val ruleNames: Set<String> get() = rules.filter { !it.isPrivate }.map { it.display }.toSet()

    class LoadReport(val source: String, val loaded: Int, val skipped: List<Pair<String, String>>)

    /** prefilter >= 0: non è una stringa di regola ma il "pezzo fisso" che abilita la regex n. prefilter. */
    private class Lit(val slot: Int, val length: Int, val wide: Boolean, val fullword: Boolean, val prefilter: Int = -1)

    private class Rx(val pattern: Pattern, val slot: Int, val hasAtom: Boolean, val maxLen: Int)

    private class CompiledRule(
        val name: String,
        /** Nome mostrato all'utente (le regole generate dagli indicatori hanno un nome leggibile nei metadati). */
        val display: String,
        /** Etichetta del motore nei rilevamenti: "YARA" oppure "Indicatori". */
        val label: String,
        val source: String,
        val description: String,
        val isPrivate: Boolean,
        /** La regola guarda solo nome, firma, permessi o componenti: nessuna prova nel contenuto. */
        val metadataOnly: Boolean,
        /** Solo per le regole degli indicatori: testo di ogni stringa, per mostrare che cosa è stato trovato. */
        val texts: Map<Int, String>?,
        val slotOf: Map<String, Int>,
        val condition: Expr,
    )

    private class Ctx(
        val counts: IntArray, val meta: AppMetadata?, val filesize: Long,
        /** Stringhe trovate all'inizio di un file. */
        val atZero: BooleanArray,
        /** Primi 4 byte (in esadecimale) del contenitore e di ogni file al suo interno. */
        val heads: Set<String>,
    ) {
        val results = HashMap<String, Boolean>()
        lateinit var rule: CompiledRule
    }

    override fun scan(subject: ScanSubject): List<Detection> {
        if (rules.isEmpty()) return emptyList()
        val counts = IntArray(slotCount)
        val atZero = BooleanArray(slotCount)
        val heads = HashSet<String>()
        subject.fileHead?.let { heads += headHex(it) }
        for (block in subject.blocks()) {
            heads += headHex(block.bytes)
            countMatches(block.bytes, counts, atZero)
        }

        val ctx = Ctx(counts, subject.metadata, subject.fileSize, atZero, heads)
        val out = ArrayList<Detection>()
        for (r in rules) {
            ctx.rule = r
            val hit = try { bool(eval(r.condition, ctx)) } catch (e: Exception) { false }
            ctx.results["${r.source}/${r.name}"] = hit
            // Le regole "solo metadati" (es. "si chiama X ma non ha la firma Y") non valgono per le app
            // preinstallate o arrivate da uno store ufficiale: lì l'identità è già verificata e le
            // impronte scritte nelle regole pubbliche sono spesso superate. Restano attive per gli APK installati a mano.
            if (hit && !r.isPrivate && !(r.metadataOnly && ctx.meta?.trustedSource == true)) {
                out += Detection(
                    engine = r.label,
                    name = r.display,
                    description = r.texts?.let { t ->
                        r.description + ". Trovato: " + t.filter { counts[it.key] > 0 }.values.take(3).joinToString(", ")
                    } ?: r.description,
                    source = r.source,
                    severity = Severity.SUSPICIOUS,
                )
            }
        }
        return out
    }

    private fun headHex(b: ByteArray): String = buildString { for (i in 0 until minOf(4, b.size)) append("%02x".format(b[i])) }

    private fun countMatches(b: ByteArray, counts: IntArray, atZero: BooleanArray) {
        // Per ogni regex: dove compare il suo "pezzo fisso" in questo blocco (prime MAX_HITS posizioni).
        val hitN = IntArray(regexes.size)
        val hitPos = arrayOfNulls<IntArray>(regexes.size)
        fun atomHit(rx: Int, end: Int) {
            val n = hitN[rx]++
            if (n < MAX_HITS) (hitPos[rx] ?: IntArray(MAX_HITS).also { hitPos[rx] = it })[n] = end
        }
        acCS.search(b) { id, end ->
            val l = csLits[id]
            if (l.prefilter >= 0) atomHit(l.prefilter, end)
            else if (counts[l.slot] < CAP && (!l.fullword || boundaryOk(b, end - l.length, end, l.wide))) {
                counts[l.slot]++
                if (end == l.length) atZero[l.slot] = true
            }
        }
        if (!acCI.isEmpty) {
            acCI.search(b) { id, end ->
                val l = ciLits[id]
                if (l.prefilter >= 0) atomHit(l.prefilter, end)
                else if (counts[l.slot] < CAP && (!l.fullword || boundaryOk(b, end - l.length, end, l.wide))) {
                counts[l.slot]++
                if (end == l.length) atZero[l.slot] = true
            }
            }
        }
        for (i in regexes.indices) {
            val rx = regexes[i]
            val slot = rx.slot
            // Regex eseguita solo se il suo pezzo fisso è presente nel blocco (come fa YARA).
            if (counts[slot] >= CAP || (rx.hasAtom && hitN[i] == 0)) continue
            try {
                val m = rx.pattern.matcher(Latin1CharSequence(b, System.nanoTime() + REGEX_BUDGET_NS))
                if (rx.hasAtom && rx.maxLen > 0 && hitN[i] <= MAX_HITS) {
                    // La corrispondenza ha lunghezza limitata: basta cercare attorno a ogni pezzo fisso trovato,
                    // invece di scorrere l'intero blocco.
                    var prevEnd = 0
                    val pos = hitPos[i]!!
                    for (k in 0 until hitN[i]) {
                        val from = maxOf(prevEnd, pos[k] - rx.maxLen)
                        val to = minOf(b.size, pos[k] + rx.maxLen)
                        if (from >= to) continue
                        m.region(from, to)
                        while (m.find()) {
                            if (m.start() == 0) atZero[slot] = true
                            if (++counts[slot] >= CAP) break
                        }
                        prevEnd = to
                    }
                } else {
                    while (m.find()) {
                        if (m.start() == 0) atZero[slot] = true
                        if (++counts[slot] >= CAP) break
                    }
                }
            } catch (e: RegexTimeout) {
                // regex troppo lenta su questo blocco: si passa oltre
            } catch (e: StackOverflowError) {
            }
        }
    }

    // ------------------------------------------------------------------ valutazione

    private fun bool(v: Any): Boolean = when (v) {
        is Boolean -> v
        is Long -> v != 0L
        is String -> v.isNotEmpty()
        else -> false
    }

    private fun num(v: Any): Long = when (v) {
        is Long -> v
        is Boolean -> if (v) 1 else 0
        else -> 0
    }

    private fun eval(e: Expr, c: Ctx): Any = when (e) {
        TrueE -> true
        FalseE -> false
        FilesizeE -> c.filesize
        is NumE -> e.v
        is StrLitE -> e.v
        is RegexE -> e
        is AndE -> bool(eval(e.l, c)) && bool(eval(e.r, c))
        is OrE -> bool(eval(e.l, c)) || bool(eval(e.r, c))
        is NotE -> !bool(eval(e.e, c))
        is CmpE -> {
            val l = eval(e.l, c)
            val r = eval(e.r, c)
            if (l is String || r is String) {
                when (e.op) { "==" -> l == r; "!=" -> l != r; else -> false }
            } else {
                val a = num(l); val b = num(r)
                when (e.op) {
                    "==" -> a == b; "!=" -> a != b; "<" -> a < b
                    "<=" -> a <= b; ">" -> a > b; ">=" -> a >= b
                    else -> false
                }
            }
        }
        is ArithE -> {
            val a = num(eval(e.l, c)); val b = num(eval(e.r, c))
            when (e.op) {
                "+" -> a + b; "-" -> a - b; "*" -> a * b
                "\\" -> if (b == 0L) 0L else a / b
                "%" -> if (b == 0L) 0L else a % b
                else -> 0L
            }
        }
        is StrRefE -> c.counts[c.rule.slotOf.getValue(e.id)] > 0
        is CountE -> c.counts[c.rule.slotOf.getValue(e.id)].toLong()
        is StrAtE -> c.atZero[c.rule.slotOf.getValue(e.id)]
        is MagicE -> { val hex = headHex(e.bytes); c.heads.any { it.startsWith(hex) } }
        is SlotE -> c.counts[e.slot] > 0
        is OfE -> {
            val ids = e.selectors!!
            val matched = ids.count { c.counts[c.rule.slotOf.getValue(it)] > 0 }
            when (e.quant) {
                Quant.ANY -> matched >= 1
                Quant.ALL -> matched == ids.size
                Quant.NONE -> matched == 0
                Quant.AT_LEAST -> matched >= num(eval(e.n!!, c))
            }
        }
        is RuleRefE -> c.results["${c.rule.source}/${e.name}"] ?: false
        is CallE -> Androguard.call(e.func, e.args, c.meta)
        is FieldE -> Androguard.field(e.name, c.meta)
    }

    // ------------------------------------------------------------------ utilità

    private class RegexTimeout : RuntimeException()

    /** Vista dei byte come caratteri Latin-1 (1 byte = 1 carattere) senza copiarli; interrompe le regex troppo lente. */
    private class Latin1CharSequence(
        private val b: ByteArray,
        private val deadline: Long,
        private val start: Int = 0,
        private val end: Int = b.size,
    ) : CharSequence {
        private var ticks = 0
        override val length: Int get() = end - start
        override fun get(index: Int): Char {
            if (++ticks and 0xFFFF == 0 && System.nanoTime() > deadline) throw RegexTimeout()
            return (b[start + index].toInt() and 0xff).toChar()
        }
        override fun subSequence(startIndex: Int, endIndex: Int): CharSequence =
            Latin1CharSequence(b, deadline, start + startIndex, start + endIndex)
        override fun toString(): String = String(b, start, end - start, Charsets.ISO_8859_1)
    }

    companion object {
        private const val CAP = 10_000
        private const val MAX_HITS = 512
        private const val REGEX_BUDGET_NS = 2_000_000_000L

        private fun isWordByte(v: Byte): Boolean {
            val c = v.toInt() and 0xff
            return c in 'a'.code..'z'.code || c in 'A'.code..'Z'.code || c in '0'.code..'9'.code
        }

        private fun boundaryOk(b: ByteArray, start: Int, end: Int, wide: Boolean): Boolean {
            val before = if (wide) start - 2 else start - 1
            val okBefore = before < 0 || !isWordByte(b[before])
            val okAfter = end >= b.size || !isWordByte(b[end])
            return okBefore && okAfter
        }

        private fun asciiLower(b: ByteArray): ByteArray {
            val out = b.copyOf()
            for (i in out.indices) {
                val v = out[i].toInt()
                if (v in 'A'.code..'Z'.code) out[i] = (v + 32).toByte()
            }
            return out
        }

        private fun lower(b: ByteArray) = asciiLower(b)

        /** Autore e licenza della regola: molte licenze delle regole pubbliche chiedono di citarli. */
        private fun credit(meta: Map<String, String>): String {
            val parts = listOfNotNull(
                meta["author"]?.takeIf { it.isNotBlank() }?.let { "autore: ${it.take(80)}" },
                meta["license"]?.takeIf { it.isNotBlank() }?.let { "licenza: ${it.take(60)}" },
            )
            return if (parts.isEmpty()) "" else " (${parts.joinToString(", ")})"
        }

        private fun widen(b: ByteArray): ByteArray {
            val out = ByteArray(b.size * 2)
            for (i in b.indices) out[i * 2] = b[i]
            return out
        }

        /**
         * Compila un insieme di file di regole: lista di (nome sorgente, testo).
         * Le regole non supportate vengono saltate ed elencate nel report.
         */
        /**
         * Soglia di "specificità": una regola pubblica viene scartata se può scattare con
         * meno di questi byte di prove (es. la sola parola "eval"), perché segnalerebbe
         * quasi ogni app. Le regole private (mattoni per altre regole) non sono filtrate.
         */
        const val DEFAULT_MIN_WEIGHT = 7

        fun compile(sources: List<Pair<String, String>>, minWeight: Int = DEFAULT_MIN_WEIGHT): YaraEngine {
            val csBytes = ArrayList<ByteArray>(); val csLits = ArrayList<Lit>()
            val ciBytes = ArrayList<ByteArray>(); val ciLits = ArrayList<Lit>()
            val regexes = ArrayList<Rx>()
            val urlSlots = HashMap<String, Int>()
            var slots = 0
            val compiled = ArrayList<CompiledRule>()
            val reports = ArrayList<LoadReport>()

            for ((sourceName, text) in sources) {
                val parsed = YaraParser(text).parse()
                val skipped = parsed.skipped.toMutableList()
                var loaded = 0
                val defined = HashSet<String>()
                val ruleWeights = HashMap<String, Int>()
                val ruleContent = HashMap<String, Boolean>()
                for (rule in parsed.rules) {
                    // Rollback delle aggiunte se la regola si rivela non supportata.
                    val mark = Mark(csBytes.size, ciBytes.size, regexes.size, slots, HashMap(urlSlots))
                    try {
                        val slotOf = HashMap<String, Int>()
                        for (s in rule.strings) {
                            val slot = slots++
                            slotOf[s.id] = slot
                            when (s) {
                                is TextString -> {
                                    val variants = ArrayList<Pair<ByteArray, Boolean>>()
                                    if (s.ascii) variants += s.value to false
                                    if (s.wide) variants += widen(s.value) to true
                                    for ((v, wide) in variants) {
                                        if (v.isEmpty()) throw YaraSyntax("stringa vuota ${s.id}")
                                        if (s.nocase) { ciBytes += lower(v); ciLits += Lit(slot, v.size, wide, s.fullword) }
                                        else { csBytes += v; csLits += Lit(slot, v.size, wide, s.fullword) }
                                    }
                                }
                                is HexString -> if (s.literal != null) {
                                    csBytes += s.literal; csLits += Lit(slot, s.literal.size, false, false)
                                } else {
                                    addRegex(YaraParser.compileRegex(s.regex!!, "s"), s.regex, false, slot, regexes, csBytes, csLits, ciBytes, ciLits, s.maxLen)
                                }
                                is RegexString -> addRegex(
                                    YaraParser.compileRegex(s.regex, if (s.dotall) "s" else "", s.nocase),
                                    s.regex, s.nocase, slot, regexes, csBytes, csLits, ciBytes, ciLits,
                                )
                            }
                        }
                        val ids = rule.strings.map { it.id }
                        val cond = transform(rule.condition, ids, defined) { arg ->
                            when (arg) {
                                is StrLitE -> urlSlots.getOrPut("s:" + arg.v.lowercase()) {
                                    val slot = slots++
                                    val v = arg.v.lowercase().toByteArray(Charsets.UTF_8)
                                    if (v.isEmpty()) throw YaraSyntax("url vuoto")
                                    ciBytes += v; ciLits += Lit(slot, v.size, false, false)
                                    slot
                                }
                                is RegexE -> urlSlots.getOrPut("r:" + arg.source) {
                                    val slot = slots++
                                    addRegex(
                                        arg.pattern, arg.pattern.pattern(),
                                        arg.pattern.flags() and Pattern.CASE_INSENSITIVE != 0,
                                        slot, regexes, csBytes, csLits, ciBytes, ciLits,
                                    )
                                    slot
                                }
                                else -> throw YaraUnsupported("argomento di androguard.url non valido")
                            }
                        }
                        val strength = rule.strings.associate { it.id to stringWeight(it) }
                        val w = weight(cond, strength, ruleWeights)
                        if (!rule.isPrivate && w < minWeight) {
                            throw YaraUnsupported("regola troppo generica (scatterebbe su quasi ogni app)")
                        }
                        ruleWeights[rule.name] = w
                        val content = usesContent(cond, ruleContent)
                        ruleContent[rule.name] = content
                        compiled += CompiledRule(
                            name = rule.name,
                            display = rule.meta["display_name"] ?: rule.name,
                            label = if (sourceName.startsWith("indicatori")) "Indicatori" else "YARA",
                            source = sourceName,
                            description = (rule.meta["description"] ?: rule.meta["info"] ?: rule.meta["information"]
                                ?: "Corrispondenza con la regola YARA ${rule.name}") + credit(rule.meta),
                            isPrivate = rule.isPrivate,
                            metadataOnly = !content,
                            texts = if (sourceName.startsWith("indicatori")) {
                                rule.strings.filterIsInstance<TextString>().associate { slotOf.getValue(it.id) to String(it.value, Charsets.ISO_8859_1) }
                            } else null,
                            slotOf = slotOf,
                            condition = cond,
                        )
                        defined += rule.name
                        loaded++
                    } catch (e: Exception) {
                        mark.rollback(csBytes, csLits, ciBytes, ciLits, regexes, urlSlots)
                        slots = mark.slots
                        skipped += rule.name to (e.message ?: e.javaClass.simpleName)
                    }
                }
                reports += LoadReport(sourceName, loaded, skipped)
            }
            return YaraEngine(
                compiled, slots, csLits, ciLits,
                AhoCorasick(csBytes), AhoCorasick(ciBytes, ignoreCase = true), regexes, reports,
            )
        }

        private fun isByteRead(e: Expr) = e is CallE && YaraParser.intReader.matches(e.func)

        private fun usesContent(e: Expr, rc: Map<String, Boolean>): Boolean = when (e) {
            is AndE -> usesContent(e.l, rc) || usesContent(e.r, rc)
            is OrE -> usesContent(e.l, rc) || usesContent(e.r, rc)
            is NotE -> usesContent(e.e, rc)
            is CmpE -> usesContent(e.l, rc) || usesContent(e.r, rc)
            is ArithE -> usesContent(e.l, rc) || usesContent(e.r, rc)
            is StrRefE, is CountE, is OfE, is SlotE, is StrAtE, is MagicE -> true
            is RuleRefE -> rc[e.name] ?: false
            else -> false
        }

        private fun stringWeight(s: StringDef): Int = when (s) {
            is TextString -> s.value.size
            is HexString -> s.literal?.size ?: (literalAtom(s.regex!!)?.size ?: 2)
            is RegexString -> literalAtom(s.regex)?.size ?: 2
        }

        /** Quanti byte di "prove" servono come minimo perché la condizione sia vera. */
        private fun weight(e: Expr, sw: Map<String, Int>, rw: Map<String, Int>): Int = when (e) {
            is AndE -> minOf(NEVER, weight(e.l, sw, rw) + weight(e.r, sw, rw))
            is OrE -> minOf(weight(e.l, sw, rw), weight(e.r, sw, rw))
            is CmpE -> maxOf(weight(e.l, sw, rw), weight(e.r, sw, rw))
            is StrRefE -> sw[e.id] ?: 0
            is CountE -> sw[e.id] ?: 0
            is StrAtE -> sw[e.id] ?: 0
            is MagicE -> 2
            is OfE -> {
                val w = e.selectors!!.map { sw[it] ?: 0 }.sorted()
                when (e.quant) {
                    Quant.ANY -> w.first()
                    Quant.ALL -> w.sum()
                    Quant.NONE -> 0
                    Quant.AT_LEAST -> w.take((((e.n as? NumE)?.v) ?: 1L).toInt().coerceIn(0, w.size)).sum()
                }
            }
            is RuleRefE -> rw[e.name] ?: 0
            is SlotE -> 10
            is CallE -> when {
                // Il modulo cuckoo qui è sempre falso: in un "or" non rende la regola più debole.
                e.func.startsWith("cuckoo.") -> NEVER
                else -> callWeight(e.func)
            }
            is FieldE -> 0
            else -> 0
        }

        private const val NEVER = 100_000

        private fun callWeight(func: String): Int = when (func) {
                "androguard.permission" -> 3
                "androguard.certificate.sha1", "androguard.package_name", "androguard.app_name" -> 100
                "androguard.activity", "androguard.service", "androguard.receiver",
                "androguard.certificate.issuer", "androguard.certificate.subject" -> 12
                else -> 0
        }

        private fun addRegex(
            p: Pattern, source: String, nocase: Boolean, slot: Int, regexes: ArrayList<Rx>,
            csB: ArrayList<ByteArray>, csL: ArrayList<Lit>, ciB: ArrayList<ByteArray>, ciL: ArrayList<Lit>,
            maxLen: Int = -1,
        ) {
            val atom = literalAtom(source)
            val idx = regexes.size
            regexes += Rx(p, slot, atom != null, maxLen)
            if (atom != null) {
                if (nocase) { ciB += asciiLower(atom); ciL += Lit(-1, atom.size, false, false, idx) }
                else { csB += atom; csL += Lit(-1, atom.size, false, false, idx) }
            }
        }

        /**
         * Estrae il pezzo letterale più lungo che deve comparire in ogni corrispondenza
         * della regex (fuori da gruppi e non seguito da quantificatori opzionali).
         * Restituisce null se non è sicuro estrarlo: la regex verrà allora eseguita sempre.
         */
        fun literalAtom(re: String): ByteArray? {
            if (Regex("\\(\\?[^:]").containsMatchIn(re)) return null
            var best = ByteArray(0)
            val cur = ArrayList<Byte>()
            var depth = 0
            var i = 0
            fun flush() {
                if (cur.size > best.size) best = cur.toByteArray()
                cur.clear()
            }
            fun skipQuantifier() {
                if (i < re.length && re[i] in "*+?") { i++; if (i < re.length && re[i] == '?') i++ }
                else if (i < re.length && re[i] == '{') { val e = re.indexOf('}', i); i = if (e < 0) re.length else e + 1 }
            }
            while (i < re.length) {
                val c = re[i]
                var lit: Int = -1
                when {
                    c == '\\' && i + 1 < re.length -> {
                        val n = re[i + 1]
                        if (n == 'x' && i + 3 < re.length) {
                            lit = re.substring(i + 2, i + 4).toIntOrNull(16) ?: return null
                            i += 4
                        } else if (n.isLetterOrDigit()) {
                            flush(); i += 2; skipQuantifier(); continue
                        } else {
                            lit = n.code; i += 2
                        }
                    }
                    c == '[' -> {
                        flush()
                        i++
                        if (i < re.length && re[i] == '^') i++
                        if (i < re.length && re[i] == ']') i++
                        while (i < re.length && re[i] != ']') { if (re[i] == '\\') i++; i++ }
                        i++
                        skipQuantifier()
                        continue
                    }
                    c == '|' -> { if (depth == 0) return null; flush(); i++; continue }
                    c == '(' -> { flush(); depth++; i++; if (re.startsWith("?:", i)) i += 2; continue }
                    c == ')' -> { flush(); depth--; i++; skipQuantifier(); continue }
                    c == '.' || c == '^' || c == '$' -> { flush(); i++; skipQuantifier(); continue }
                    c == '*' || c == '?' || c == '{' -> {
                        if (cur.isNotEmpty()) cur.removeAt(cur.size - 1)
                        flush(); skipQuantifier(); continue
                    }
                    c == '+' -> { flush(); i++; continue }
                    else -> { lit = c.code; i++ }
                }
                if (lit > 0xff) { flush(); continue }
                if (depth == 0) cur += lit.toByte() else flush()
            }
            flush()
            return if (best.size >= 3) best else null
        }

        private class Mark(val cs: Int, val ci: Int, val re: Int, val slots: Int, val urls: HashMap<String, Int>) {
            fun rollback(
                csB: ArrayList<ByteArray>, csL: ArrayList<Lit>,
                ciB: ArrayList<ByteArray>, ciL: ArrayList<Lit>,
                rx: ArrayList<Rx>, urlSlots: HashMap<String, Int>,
            ) {
                while (csB.size > cs) { csB.removeAt(csB.size - 1); csL.removeAt(csL.size - 1) }
                while (ciB.size > ci) { ciB.removeAt(ciB.size - 1); ciL.removeAt(ciL.size - 1) }
                while (rx.size > re) rx.removeAt(rx.size - 1)
                urlSlots.clear(); urlSlots.putAll(urls)
            }
        }

        /** Valida la condizione, risolve i selettori di stringa e sostituisce androguard.url con slot di ricerca. */
        private fun transform(e: Expr, ids: List<String>, definedRules: Set<String>, urlSlot: (Expr) -> Int): Expr {
            fun t(x: Expr) = transform(x, ids, definedRules, urlSlot)
            fun check(id: String) { if (id !in ids) throw YaraSyntax("stringa $id non definita") }
            return when (e) {
                is AndE -> AndE(t(e.l), t(e.r))
                is OrE -> OrE(t(e.l), t(e.r))
                is NotE -> NotE(t(e.e))
                is CmpE -> when {
                    // Le dimensioni nelle regole si riferiscono a volte all'APK e a volte al file interno:
                    // non potendo distinguere, i vincoli di dimensione non vengono applicati.
                    e.l is FilesizeE || e.r is FilesizeE -> TrueE
                    isByteRead(e.l) || isByteRead(e.r) -> {
                        val call = (if (isByteRead(e.l)) e.l else e.r) as CallE
                        val value = ((if (isByteRead(e.l)) e.r else e.l) as? NumE)?.v
                        val at = (call.args.singleOrNull() as? NumE)?.v
                        if (e.op != "==" || value == null || at != 0L) throw YaraUnsupported("lettura di byte in una posizione o con un confronto non gestiti")
                        val size = Regex("\\d+").find(call.func)!!.value.toInt() / 8
                        val big = call.func.endsWith("be")
                        MagicE(ByteArray(size) { i -> (value shr (8 * (if (big) size - 1 - i else i))).toByte() })
                    }
                    else -> CmpE(e.op, t(e.l), t(e.r))
                }
                is ArithE -> ArithE(e.op, t(e.l), t(e.r))
                is StrRefE -> { check(e.id); e }
                is CountE -> { check(e.id); e }
                is StrAtE -> { check(e.id); e }
                is OfE -> {
                    val resolved = if (e.selectors == null) ids else e.selectors.flatMap { sel ->
                        if (sel.endsWith("*")) ids.filter { it.startsWith(sel.dropLast(1)) }.also {
                            if (it.isEmpty()) throw YaraSyntax("nessuna stringa per $sel")
                        } else { check(sel); listOf(sel) }
                    }
                    if (resolved.isEmpty()) throw YaraSyntax("'of them' senza stringhe")
                    OfE(e.quant, e.n?.let { t(it) }, resolved)
                }
                is RuleRefE -> {
                    if (e.name !in definedRules) throw YaraUnsupported("riferimento a regola o variabile '${e.name}' non definita")
                    e
                }
                is CallE -> {
                    Androguard.checkSupported(e.func)
                    if (e.func == "androguard.url") {
                        val arg = e.args.singleOrNull() ?: throw YaraSyntax("androguard.url richiede un argomento")
                        SlotE(urlSlot(arg))
                    } else CallE(e.func, e.args.map { t(it) })
                }
                is FieldE -> { Androguard.checkSupported(e.name); e }
                else -> e
            }
        }
    }
}

/**
 * Implementazione del modulo "androguard" (Koodous) usato da quasi tutte le regole
 * YARA pubbliche per Android, alimentato dai dati di PackageManager.
 * Il modulo "cuckoo" (analisi dinamica in sandbox) non è disponibile sul telefono:
 * le sue funzioni restituiscono sempre falso.
 */
object Androguard {

    fun checkSupported(name: String) {
        if (!name.startsWith("androguard.") && !name.startsWith("cuckoo.")) {
            throw YaraUnsupported("modulo non supportato: $name")
        }
    }

    fun call(name: String, args: List<Expr>, m: AppMetadata?): Boolean {
        if (m == null || name.startsWith("cuckoo.")) return false
        val a = args.firstOrNull() ?: return false

        fun matches(v: String?): Boolean = v != null && when (a) {
            is StrLitE -> v == a.v
            is RegexE -> a.pattern.matcher(v).find()
            else -> false
        }

        fun contains(v: String): Boolean = when (a) {
            is StrLitE -> v.contains(a.v, ignoreCase = true)
            is RegexE -> a.pattern.matcher(v).find()
            else -> false
        }

        fun component(list: List<String>) = list.any { comp ->
            matches(comp) || (a is StrLitE && a.v.startsWith(".") && comp == m.packageName + a.v)
        }

        return when (name) {
            "androguard.package_name" -> matches(m.packageName)
            "androguard.app_name" -> matches(m.appName)
            "androguard.permission" -> m.permissions.any { matches(it) }
            "androguard.activity" -> component(m.activities)
            "androguard.service" -> component(m.services)
            "androguard.receiver" -> component(m.receivers)
            "androguard.certificate.sha1" ->
                a is StrLitE && m.certSha1.any { it.equals(a.v.replace(":", "").trim(), ignoreCase = true) }
            "androguard.certificate.issuer" -> m.certIssuers.any { contains(it) }
            "androguard.certificate.subject" -> m.certSubjects.any { contains(it) }
            else -> false // es. androguard.filter: non disponibile, regola non soddisfatta da questo ramo
        }
    }

    fun field(name: String, m: AppMetadata?): Long {
        if (m == null) return 0
        return when (name) {
            "androguard.permissions_number" -> m.permissions.size.toLong()
            "androguard.min_sdk" -> m.minSdk.toLong()
            "androguard.target_sdk" -> m.targetSdk.toLong()
            else -> 0
        }
    }
}
