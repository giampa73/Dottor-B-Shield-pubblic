package it.bbshield.antivirus.engine.yara

/**
 * Automa di Aho-Corasick sui byte: trova tutte le stringhe delle regole
 * con una sola passata sul contenuto, indipendentemente da quante sono.
 * È ciò che rende veloce la scansione anche con centinaia di regole.
 */
class AhoCorasick(input: List<ByteArray>, ignoreCase: Boolean = false) {

    private val patterns: List<ByteArray> = if (!ignoreCase) input else input.map { p ->
        ByteArray(p.size) { i -> val v = p[i].toInt(); if (v in 'A'.code..'Z'.code) (v + 32).toByte() else p[i] }
    }

    private val classOf = IntArray(256)        // byte -> classe dell'alfabeto compattato (0 = byte assente nei pattern)
    private val alpha: Int
    private val delta: IntArray                 // transizioni complete: stato * alpha + classe
    private val outputs: Array<IntArray?>       // pattern che terminano esattamente in uno stato
    private val dictLink: IntArray              // stato successivo (via fallimenti) che ha output
    val patternLength: IntArray = IntArray(patterns.size) { patterns[it].size }
    val isEmpty: Boolean = patterns.none { it.isNotEmpty() }

    init {
        var next = 1
        for (p in patterns) for (b in p) {
            val v = b.toInt() and 0xff
            if (classOf[v] == 0) classOf[v] = next++
        }
        // Senza distinzione tra maiuscole e minuscole: le maiuscole ASCII finiscono nella classe della minuscola,
        // così si cerca direttamente nel contenuto originale senza crearne una copia in minuscolo.
        if (ignoreCase) for (u in 'A'.code..'Z'.code) classOf[u] = classOf[u + 32]
        alpha = next

        // 1) Trie
        val children = ArrayList<IntArray>()
        val outs = ArrayList<MutableList<Int>?>()
        children.add(IntArray(alpha) { -1 }); outs.add(null)
        patterns.forEachIndexed { id, p ->
            if (p.isEmpty()) return@forEachIndexed
            var s = 0
            for (b in p) {
                val c = classOf[b.toInt() and 0xff]
                var t = children[s][c]
                if (t == -1) {
                    t = children.size
                    children.add(IntArray(alpha) { -1 }); outs.add(null)
                    children[s][c] = t
                }
                s = t
            }
            (outs[s] ?: mutableListOf<Int>().also { outs[s] = it }).add(id)
        }

        // 2) Collegamenti di fallimento (BFS) e automa deterministico completo
        val n = children.size
        delta = IntArray(n * alpha)
        val fail = IntArray(n)
        dictLink = IntArray(n)
        outputs = Array(n) { outs[it]?.toIntArray() }
        val queue = IntArray(n)
        var head = 0
        var tail = 0
        for (c in 0 until alpha) {
            val t = children[0][c]
            if (t == -1 || c == 0) {
                delta[c] = 0
            } else {
                delta[c] = t; fail[t] = 0; queue[tail++] = t
            }
        }
        while (head < tail) {
            val s = queue[head++]
            dictLink[s] = if (outputs[fail[s]] != null) fail[s] else dictLink[fail[s]]
            for (c in 0 until alpha) {
                val t = children[s][c]
                if (t == -1 || c == 0) {
                    delta[s * alpha + c] = delta[fail[s] * alpha + c]
                } else {
                    fail[t] = delta[fail[s] * alpha + c]
                    delta[s * alpha + c] = t
                    queue[tail++] = t
                }
            }
        }
    }

    /** Chiama onMatch(idPattern, fineEsclusa) per ogni occorrenza. */
    fun search(text: ByteArray, onMatch: (Int, Int) -> Unit) {
        if (isEmpty) return
        var s = 0
        val a = alpha
        for (i in text.indices) {
            s = delta[s * a + classOf[text[i].toInt() and 0xff]]
            if (s == 0) continue
            var t = if (outputs[s] != null) s else dictLink[s]
            while (t > 0) {
                for (id in outputs[t]!!) onMatch(id, i + 1)
                t = dictLink[t]
            }
        }
    }
}
