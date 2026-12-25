package it.bbshield.antivirus.engine.yara

import java.io.ByteArrayOutputStream
import java.util.regex.Pattern

/**
 * Parser di un sottoinsieme del linguaggio YARA, sufficiente per le regole
 * pubbliche per Android:
 *  - stringhe testuali (nocase, wide, ascii, fullword), esadecimali (jolly, salti,
 *    alternative) e regex;
 *  - condizioni con and/or/not, parentesi, confronti, #conteggi, filesize,
 *    "any/all/none/N of them|($a*)", riferimenti ad altre regole;
 *  - chiamate di modulo "androguard.*" (e "cuckoo.*", sempre falso).
 * Una regola con costrutti non gestiti (for, at, in, @, !, pe.*, xor...) viene
 * saltata singolarmente, senza invalidare il resto del file.
 */
class YaraParser(private val src: String) {

    class Result(val rules: List<RuleDef>, val skipped: List<Pair<String, String>>)

    private var pos = 0
    private val rules = ArrayList<RuleDef>()
    private val skipped = ArrayList<Pair<String, String>>()

    fun parse(): Result {
        while (true) {
            skipWs()
            if (eof()) break
            val start = pos
            try {
                parseTopLevel()
            } catch (e: Exception) {
                val name = guessRuleName(start)
                skipped += name to (e.message ?: e.javaClass.simpleName)
                pos = maxOf(pos, start + 1)
                resyncToNextRule()
            }
        }
        return Result(rules, skipped)
    }

    // ------------------------------------------------------------------ top level

    private fun parseTopLevel() {
        val word = readIdent() ?: throw YaraSyntax("atteso 'rule' alla posizione $pos")
        when (word) {
            "import", "include" -> { skipWs(); readQuoted() }
            "private", "global", "rule" -> {
                var isPrivate = false
                var w = word
                while (w == "private" || w == "global") {
                    if (w == "private") isPrivate = true
                    skipWs(); w = readIdent() ?: throw YaraSyntax("atteso 'rule'")
                }
                if (w != "rule") throw YaraSyntax("atteso 'rule', trovato '$w'")
                parseRule(isPrivate)
            }
            else -> throw YaraSyntax("parola inattesa '$word'")
        }
    }

    private fun parseRule(isPrivate: Boolean) {
        skipWs()
        val name = readIdent() ?: throw YaraSyntax("nome regola mancante")
        skipWs()
        val tags = ArrayList<String>()
        if (peek() == ':') {
            pos++
            while (true) {
                skipWs()
                if (peek() == '{') break
                tags += readIdent() ?: throw YaraSyntax("tag non valido nella regola $name")
            }
        }
        expect('{')
        val meta = LinkedHashMap<String, String>()
        val strings = ArrayList<StringDef>()
        var condition: Expr? = null
        while (true) {
            skipWs()
            if (peek() == '}') { pos++; break }
            val section = readIdent() ?: throw YaraSyntax("sezione attesa nella regola $name")
            skipWs(); expect(':')
            when (section) {
                "meta" -> parseMeta(meta)
                "strings" -> parseStrings(strings)
                "condition" -> {
                    val toks = ConditionTokens()
                    condition = toks.parseCondition()
                }
                else -> throw YaraSyntax("sezione sconosciuta '$section'")
            }
        }
        val cond = condition ?: throw YaraSyntax("regola $name senza condizione")
        rules += RuleDef(name, tags, meta, strings, cond, isPrivate)
    }

    private fun parseMeta(meta: MutableMap<String, String>) {
        while (true) {
            skipWs()
            val save = pos
            val key = readIdent()
            if (key == null) { pos = save; return }
            skipWs()
            if (peek() != '=') { pos = save; return }
            pos++
            skipWs()
            val value = when {
                peek() == '"' -> readQuoted()
                else -> readWhile { !it.isWhitespace() && it != '}' }
            }
            meta[key] = value
        }
    }

    private fun parseStrings(out: MutableList<StringDef>) {
        var anon = 0
        while (true) {
            skipWs()
            if (peek() != '$') return
            pos++
            var id = "$" + readWhile { it.isLetterOrDigit() || it == '_' }
            if (id == "$") id = "\$__anon${anon++}"
            skipWs(); expect('=')
            skipWs()
            when (peek()) {
                '"' -> {
                    val bytes = readQuotedBytes()
                    val mods = readModifiers()
                    val wide = "wide" in mods
                    val ascii = "ascii" in mods || !wide
                    out += TextString(id, bytes, "nocase" in mods, ascii, wide, "fullword" in mods)
                }
                '{' -> {
                    pos++
                    // Si cerca la '}' di chiusura saltando i commenti, che possono contenere graffe.
                    val body = StringBuilder()
                    while (true) {
                        if (eof()) throw YaraSyntax("stringa esadecimale non chiusa")
                        val ch = peek()
                        when {
                            ch == '/' && peekAt(1) == '/' -> { while (!eof() && peek() != '\n') pos++ }
                            ch == '/' && peekAt(1) == '*' -> {
                                val endC = src.indexOf("*/", pos + 2)
                                pos = if (endC < 0) src.length else endC + 2
                            }
                            ch == '}' -> { pos++; break }
                            else -> { body.append(ch); pos++ }
                        }
                    }
                    readModifiers().forEach { if (it != "private") throw YaraUnsupported("modificatore '$it' su stringa hex") }
                    out += hexToDef(id, body.toString())
                }
                '/' -> {
                    val (re, flags) = readRegexLiteral()
                    val mods = readModifiers()
                    if ("wide" in mods) throw YaraUnsupported("regex 'wide'")
                    out += RegexString(id, re, 'i' in flags || "nocase" in mods, 's' in flags)
                }
                else -> throw YaraSyntax("valore della stringa $id non valido")
            }
        }
    }

    private val knownModifiers = setOf("nocase", "wide", "ascii", "fullword", "private")

    private fun readModifiers(): Set<String> {
        val mods = HashSet<String>()
        while (true) {
            skipWsInline()
            val save = pos
            val w = readIdent() ?: return mods
            if (w == "xor" || w == "base64" || w == "base64wide") throw YaraUnsupported("modificatore '$w'")
            if (w !in knownModifiers) { pos = save; return mods }
            mods += w
        }
    }

    // ------------------------------------------------------------------ hex strings

    private fun hexToDef(id: String, body: String): HexString {
        val t = body.filterNot { it.isWhitespace() }
        if (t.isEmpty()) throw YaraSyntax("stringa hex vuota $id")
        val literal = ByteArrayOutputStream()
        var isLiteral = true
        var maxLen = 0
        var unbounded = false
        val re = StringBuilder()
        var i = 0
        while (i < t.length) {
            val c = t[i]
            when {
                c == '[' -> {
                    isLiteral = false
                    val end = t.indexOf(']', i)
                    if (end < 0) throw YaraSyntax("salto non chiuso in $id")
                    val jump = t.substring(i + 1, end)
                    if (jump.endsWith("-")) unbounded = true else maxLen += jump.substringAfter('-').toInt()
                    re.append("[\\x00-\\xff]")
                    re.append(
                        when {
                            jump == "-" -> "*"
                            jump.endsWith("-") -> "{${jump.dropLast(1).toInt()},}"
                            jump.contains('-') -> {
                                val (a, b) = jump.split('-')
                                "{${a.ifEmpty { "0" }.toInt()},${b.toInt()}}"
                            }
                            else -> "{${jump.toInt()}}"
                        }
                    )
                    i = end + 1
                }
                c == '(' -> { isLiteral = false; re.append("(?:"); i++ }
                c == '|' -> { re.append('|'); i++ }
                c == ')' -> { re.append(')'); i++ }
                c == '~' -> throw YaraUnsupported("negazione nelle stringhe hex")
                else -> {
                    if (i + 1 >= t.length) throw YaraSyntax("byte hex incompleto in $id")
                    val hi = t[i]; val lo = t[i + 1]
                    maxLen++
                    i += 2
                    if (hi == '?' && lo == '?') {
                        isLiteral = false; re.append("[\\x00-\\xff]")
                    } else if (hi == '?') {
                        isLiteral = false
                        val l = lo.digitToInt(16)
                        re.append("[")
                        for (h in 0..15) re.append("\\x%02x".format(h * 16 + l))
                        re.append("]")
                    } else if (lo == '?') {
                        isLiteral = false
                        val h = hi.digitToInt(16)
                        re.append("[\\x%02x-\\x%02x]".format(h * 16, h * 16 + 15))
                    } else {
                        val v = hi.digitToInt(16) * 16 + lo.digitToInt(16)
                        literal.write(v)
                        re.append("\\x%02x".format(v))
                    }
                }
            }
        }
        return if (isLiteral) HexString(id, literal.toByteArray(), null) else HexString(id, null, re.toString(), if (unbounded) -1 else maxLen)
    }

    // ------------------------------------------------------------------ condition

    private sealed class Tok {
        data class Id(val v: String) : Tok()
        data class StrId(val v: String) : Tok()
        data class Count(val v: String) : Tok()
        data class Num(val v: Long) : Tok()
        data class Str(val v: String) : Tok()
        data class Re(val v: String, val flags: String) : Tok()
        data class Op(val v: String) : Tok()
        object End : Tok()
    }

    /** Legge i token della condizione direttamente dal sorgente fino alla '}' che chiude la regola. */
    private inner class ConditionTokens {
        private var cur: Tok = next()

        private fun next(): Tok {
            skipWs()
            if (eof()) throw YaraSyntax("fine file dentro la condizione")
            val c = peek()
            return when {
                c == '}' -> Tok.End
                c == '$' -> {
                    pos++
                    val name = readWhile { it.isLetterOrDigit() || it == '_' }
                    val star = if (peek() == '*') { pos++; "*" } else ""
                    Tok.StrId("$" + name + star)
                }
                c == '#' -> { pos++; Tok.Count("$" + readWhile { it.isLetterOrDigit() || it == '_' }) }
                c == '@' -> throw YaraUnsupported("offset '@'")
                c == '!' && peekAt(1) != '=' -> throw YaraUnsupported("lunghezza '!'")
                c.isDigit() -> Tok.Num(readNumber())
                c == '"' -> Tok.Str(readQuoted())
                c == '/' -> { val (r, f) = readRegexLiteral(); Tok.Re(r, f) }
                c.isLetter() || c == '_' -> {
                    val sb = StringBuilder(readIdent()!!)
                    while (peek() == '.' && peekAt(1) != '.' && (peekAt(1).isLetter() || peekAt(1) == '_')) {
                        pos++; sb.append('.').append(readIdent())
                    }
                    Tok.Id(sb.toString())
                }
                else -> {
                    val two = if (pos + 1 < src.length) src.substring(pos, pos + 2) else ""
                    if (two in setOf("==", "!=", "<=", ">=", "<<", ">>", "..")) { pos += 2; Tok.Op(two) }
                    else { pos++; Tok.Op(c.toString()) }
                }
            }
        }

        private fun advance(): Tok { val t = cur; cur = next(); return t }
        private fun isOp(v: String) = cur is Tok.Op && (cur as Tok.Op).v == v
        private fun isId(v: String) = cur is Tok.Id && (cur as Tok.Id).v == v
        private fun expectOp(v: String) { if (!isOp(v)) throw YaraSyntax("atteso '$v' nella condizione"); advance() }

        fun parseCondition(): Expr {
            val e = orE()
            if (cur != Tok.End) throw YaraSyntax("token inatteso nella condizione: $cur")
            // non consumiamo la '}' : la gestisce parseRule
            return e
        }

        private fun orE(): Expr {
            var l = andE()
            while (isId("or")) { advance(); l = OrE(l, andE()) }
            return l
        }

        private fun andE(): Expr {
            var l = notE()
            while (isId("and")) { advance(); l = AndE(l, notE()) }
            return l
        }

        private fun notE(): Expr {
            if (isId("not")) { advance(); return NotE(notE()) }
            return cmpE()
        }

        private val cmpOps = setOf("==", "!=", "<", "<=", ">", ">=")

        private fun cmpE(): Expr {
            val l = addE()
            val t = cur
            if (t is Tok.Op && t.v in cmpOps) { advance(); return CmpE(t.v, l, addE()) }
            if (t is Tok.Id && t.v in setOf("contains", "icontains", "matches", "startswith", "endswith", "iequals")) {
                throw YaraUnsupported("operatore '${t.v}'")
            }
            return l
        }

        private fun addE(): Expr {
            var l = mulE()
            while (isOp("+") || isOp("-")) { val op = (advance() as Tok.Op).v; l = ArithE(op, l, mulE()) }
            return l
        }

        private fun mulE(): Expr {
            var l = unary()
            while (isOp("*") || isOp("\\") || isOp("%")) { val op = (advance() as Tok.Op).v; l = ArithE(op, l, unary()) }
            return l
        }

        private fun unary(): Expr {
            if (isOp("-")) { advance(); return ArithE("-", NumE(0), unary()) }
            return primary()
        }

        private fun primary(): Expr {
            val t = advance()
            return when (t) {
                is Tok.Op -> when (t.v) {
                    "(" -> { val e = orE(); expectOp(")"); e }
                    else -> throw YaraSyntax("operatore inatteso '${t.v}'")
                }
                is Tok.Num -> {
                    if (isOp("%")) throw YaraUnsupported("percentuali in 'of'")
                    if (isId("of")) { advance(); OfE(Quant.AT_LEAST, NumE(t.v), stringSet()) } else NumE(t.v)
                }
                is Tok.StrId -> {
                    if (isId("in")) throw YaraUnsupported("'in' sulle stringhe")
                    if (isId("at")) {
                        advance()
                        val where = advance()
                        if (where is Tok.Num && where.v == 0L) StrAtE(t.v)
                        else throw YaraUnsupported("'at' con posizione diversa da 0")
                    } else StrRefE(t.v)
                }
                is Tok.Count -> {
                    if (isId("in")) throw YaraUnsupported("'#x in'")
                    CountE(t.v)
                }
                is Tok.Str -> StrLitE(t.v)
                is Tok.Re -> RegexE(compileRegex(t.v, t.flags), t.v)
                is Tok.Id -> when (t.v) {
                    "true" -> TrueE
                    "false" -> FalseE
                    "filesize" -> FilesizeE
                    "them" -> throw YaraSyntax("'them' fuori da 'of'")
                    "any", "all", "none" -> {
                        if (!isId("of")) throw YaraSyntax("atteso 'of' dopo '${t.v}'")
                        advance()
                        val q = when (t.v) { "any" -> Quant.ANY; "all" -> Quant.ALL; else -> Quant.NONE }
                        OfE(q, null, stringSet())
                    }
                    "for", "entrypoint" -> throw YaraUnsupported("'${t.v}'")
                    else -> when {
                        intReader.matches(t.v) && isOp("(") -> { advance(); CallE(t.v, args()) }
                        isOp("(") -> { advance(); CallE(t.v, args()) }
                        t.v.contains('.') -> {
                            if (isOp("[")) throw YaraUnsupported("indicizzazione '${t.v}[...]'")
                            FieldE(t.v)
                        }
                        else -> RuleRefE(t.v)
                    }
                }
                Tok.End -> throw YaraSyntax("condizione incompleta")
            }
        }

        private fun args(): List<Expr> {
            val out = ArrayList<Expr>()
            if (isOp(")")) { advance(); return out }
            while (true) {
                out += orE()
                if (isOp(",")) { advance(); continue }
                expectOp(")")
                return out
            }
        }

        /** them | ( $a, $b*, ... ) ; null = them */
        private fun stringSet(): List<String>? {
            if (isId("them")) { advance(); return null }
            expectOp("(")
            val ids = ArrayList<String>()
            while (true) {
                val t = advance()
                if (t !is Tok.StrId) throw YaraUnsupported("insieme di 'of' non basato su stringhe")
                ids += t.v
                if (isOp(",")) { advance(); continue }
                expectOp(")")
                return ids
            }
        }
    }

    // ------------------------------------------------------------------ lexical helpers

    private fun eof() = pos >= src.length
    private fun peek(): Char = if (pos < src.length) src[pos] else '\u0000'
    private fun peekAt(o: Int): Char = if (pos + o < src.length) src[pos + o] else '\u0000'

    private fun expect(c: Char) {
        if (peek() != c) throw YaraSyntax("atteso '$c' alla posizione $pos, trovato '${peek()}'")
        pos++
    }

    private fun skipWs() {
        while (!eof()) {
            val c = peek()
            when {
                c.isWhitespace() -> pos++
                c == '/' && peekAt(1) == '/' -> { while (!eof() && peek() != '\n') pos++ }
                c == '/' && peekAt(1) == '*' -> {
                    val end = src.indexOf("*/", pos + 2)
                    pos = if (end < 0) src.length else end + 2
                }
                else -> return
            }
        }
    }

    /** Spazi solo sulla stessa riga (i modificatori seguono la stringa). Salta i commenti. */
    private fun skipWsInline() {
        while (!eof()) {
            val c = peek()
            when {
                c == ' ' || c == '\t' || c == '\r' -> pos++
                c == '/' && peekAt(1) == '/' -> { while (!eof() && peek() != '\n') pos++ }
                c == '/' && peekAt(1) == '*' -> {
                    val end = src.indexOf("*/", pos + 2)
                    pos = if (end < 0) src.length else end + 2
                }
                else -> return
            }
        }
    }

    private fun readIdent(): String? {
        if (eof() || !(peek().isLetter() || peek() == '_')) return null
        return readWhile { it.isLetterOrDigit() || it == '_' }
    }

    private inline fun readWhile(pred: (Char) -> Boolean): String {
        val start = pos
        while (!eof() && pred(peek())) pos++
        return src.substring(start, pos)
    }

    private fun readNumber(): Long {
        val v: Long = if (peek() == '0' && (peekAt(1) == 'x' || peekAt(1) == 'X')) {
            pos += 2
            readWhile { it.isLetterOrDigit() && it.lowercaseChar() in "0123456789abcdef" }.toLong(16)
        } else {
            readWhile { it.isDigit() }.toLong()
        }
        return when {
            src.startsWith("KB", pos) -> { pos += 2; v * 1024 }
            src.startsWith("MB", pos) -> { pos += 2; v * 1024 * 1024 }
            else -> v
        }
    }

    private fun readQuoted(): String = String(readQuotedBytes(), Charsets.UTF_8)

    /** Stringa tra virgolette con escape YARA (\" \\ \n \t \r \xHH) restituita come byte. */
    private fun readQuotedBytes(): ByteArray {
        expect('"')
        val out = ByteArrayOutputStream()
        while (true) {
            if (eof()) throw YaraSyntax("stringa non chiusa")
            val c = src[pos++]
            when (c) {
                '"' -> return out.toByteArray()
                '\\' -> {
                    if (eof()) throw YaraSyntax("escape incompleto")
                    when (val e = src[pos++]) {
                        'n' -> out.write('\n'.code)
                        't' -> out.write('\t'.code)
                        'r' -> out.write('\r'.code)
                        'x' -> {
                            if (pos + 2 > src.length) throw YaraSyntax("escape \\x incompleto")
                            out.write(src.substring(pos, pos + 2).toInt(16)); pos += 2
                        }
                        else -> out.write(e.toString().toByteArray(Charsets.UTF_8))
                    }
                }
                else -> out.write(c.toString().toByteArray(Charsets.UTF_8))
            }
        }
    }

    /** /regex/flags → (regex, flags). Le barre escapate restano nel pattern. */
    private fun readRegexLiteral(): Pair<String, String> {
        expect('/')
        val sb = StringBuilder()
        while (true) {
            if (eof()) throw YaraSyntax("regex non chiusa")
            val c = src[pos++]
            if (c == '\\' && !eof()) {
                val n = src[pos++]
                if (n == '/') sb.append('/') else sb.append('\\').append(n)
                continue
            }
            if (c == '/') break
            if (c == '\n') throw YaraSyntax("regex su più righe")
            sb.append(c)
        }
        val flags = readWhile { it == 'i' || it == 's' }
        return sb.toString() to flags
    }

    private fun guessRuleName(from: Int): String {
        val m = Regex("rule\\s+([A-Za-z_][A-Za-z0-9_]*)").find(src, from)
        return m?.groupValues?.get(1) ?: "?"
    }

    private val ruleStart = Regex("(?m)^[ \\t]*((private|global)\\s+)*rule\\s+[A-Za-z_]")

    private fun resyncToNextRule() {
        val m = ruleStart.find(src, pos)
        pos = m?.range?.first ?: src.length
    }

    companion object {
        val intReader = Regex("u?int(8|16|32)(be)?")

        fun compileRegex(re: String, flags: String = "", nocase: Boolean = false): Pattern {
            var f = 0
            if ('i' in flags || nocase) f = f or Pattern.CASE_INSENSITIVE
            if ('s' in flags) f = f or Pattern.DOTALL
            return try {
                Pattern.compile(re, f)
            } catch (e: Exception) {
                throw YaraUnsupported("regex non compatibile: ${e.message?.lineSequence()?.firstOrNull()}")
            }
        }
    }
}
