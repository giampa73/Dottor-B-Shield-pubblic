package it.bbshield.antivirus.engine.yara

import java.util.regex.Pattern

/** Costrutto YARA valido ma non gestito da questo motore leggero: la regola viene saltata. */
class YaraUnsupported(message: String) : Exception(message)

/** Errore di sintassi nel file di regole. */
class YaraSyntax(message: String) : Exception(message)

// ---------- Stringhe della sezione "strings:" ----------

sealed class StringDef {
    abstract val id: String
}

class TextString(
    override val id: String,
    val value: ByteArray,
    val nocase: Boolean,
    val ascii: Boolean,
    val wide: Boolean,
    val fullword: Boolean,
) : StringDef()

/** Stringa esadecimale { 4D 5A ?? [2-4] (01|02) }, già convertita in pattern. */
class HexString(
    override val id: String,
    /** Valorizzato se la stringa non ha jolly: si cerca come letterale (più veloce). */
    val literal: ByteArray?,
    val regex: String?,
    /** Lunghezza massima in byte di una corrispondenza, oppure -1 se non è limitata. */
    val maxLen: Int = -1,
) : StringDef()

class RegexString(
    override val id: String,
    val regex: String,
    val nocase: Boolean,
    val dotall: Boolean,
) : StringDef()

// ---------- Albero della condizione ----------

sealed class Expr
object TrueE : Expr()
object FalseE : Expr()
object FilesizeE : Expr()
class NumE(val v: Long) : Expr()
class StrLitE(val v: String) : Expr()
class RegexE(val pattern: Pattern, val source: String) : Expr()
class AndE(val l: Expr, val r: Expr) : Expr()
class OrE(val l: Expr, val r: Expr) : Expr()
class NotE(val e: Expr) : Expr()
class CmpE(val op: String, val l: Expr, val r: Expr) : Expr()
class ArithE(val op: String, val l: Expr, val r: Expr) : Expr()
class StrRefE(val id: String) : Expr()
class CountE(val id: String) : Expr()

/** "$a at 0": la stringa si trova all'inizio di un file. */
class StrAtE(val id: String) : Expr()

/** "uint32be(0) == 0x504B0304": un file (l'APK o uno al suo interno) inizia con questi byte. */
class MagicE(val bytes: ByteArray) : Expr()

enum class Quant { ANY, ALL, NONE, AT_LEAST }

/** "any of them", "2 of ($a*)", "all of ($s1, $s2)" ... ids = selettori, eventualmente con '*'. */
class OfE(val quant: Quant, val n: Expr?, val selectors: List<String>?) : Expr()

class RuleRefE(val name: String) : Expr()
class CallE(val func: String, val args: List<Expr>) : Expr()
class FieldE(val name: String) : Expr()

/** Nodo creato in compilazione: occorrenze di un pattern globale (usato per androguard.url). */
class SlotE(val slot: Int) : Expr()

/** Regola dopo il parsing, prima della compilazione dei pattern. */
class RuleDef(
    val name: String,
    val tags: List<String>,
    val meta: Map<String, String>,
    val strings: List<StringDef>,
    val condition: Expr,
    val isPrivate: Boolean,
)
