package sh.tinfoil.internal.gateway

import sh.tinfoil.internal.transport.JsonObjectText
import sh.tinfoil.internal.transport.Span
import sh.tinfoil.internal.transport.UserCacheSecret
import java.util.TreeMap
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The cache hints of a request: what tells a gateway which requests share a
 * prompt prefix, without telling it what they say.
 *
 * The hints are a token for the cache partition, one for the body's
 * `prompt_cache_key`, one each for the tools, for the system message and for
 * the first user message, within [FIELD_BYTES] of each, one for the whole
 * first user message, and the size of the body. A token is a keyed hash
 * under a key that is derived from the request's root secret alone, so the
 * gateway can compare the tokens of that secret and nothing more. A token is
 * left out when the body has nothing for it.
 *
 * The values are read where they lie, in a text that the strict scanner has
 * accepted as one JSON object, and nesting is followed with a stack of its
 * own rather than the thread's.
 */
internal class CacheHints private constructor(private val text: ByteArray) {
    /** What is still to be flattened of a value. */
    private sealed interface Pending

    private class Value(val span: Span) : Pending

    private class Name(val bytes: ByteArray) : Pending

    /**
     * The elements of an array from the one that starts at [at], which is
     * the bracket that closes the array once there are none. [outer] is the
     * array that this one is an element of, when that one waits to learn
     * where this one ends.
     */
    private class Elements(var at: Int, val outer: Elements?) : Pending

    /**
     * The value at [span] flattened into frames of at most [budget] bytes
     * together: an array's elements in order, and an object's members in
     * the ascending byte order of their names, each name before its value,
     * where the last of the members that share a name is the one that
     * counts. A value that is missing flattens into nothing.
     */
    private fun flattened(span: Span?, budget: Int): ByteArray = Frames(budget).also { flatten(span, it) }.bytes()

    private fun flatten(span: Span?, frames: Frames) {
        val pending = ArrayDeque<Pending>()
        if (span != null) {
            pending.addLast(Value(span))
        }
        while (frames.room > 0) {
            when (val next = pending.removeLastOrNull() ?: return) {
                is Name -> frames.frame(next.bytes, 0, next.bytes.size)
                is Elements -> {
                    val at = next.at
                    when (text[at]) {
                        CLOSE_BRACKET -> next.outer?.let { it.at = afterSeparator(at + 1) }
                        // An array in an array is read as it comes, and
                        // not once more to find its end.
                        OPEN_BRACKET -> {
                            pending.addLast(next)
                            pending.addLast(Elements(skipWhitespace(at + 1), next))
                        }
                        else -> {
                            val end = JsonObjectText.valueEnd(text, at, text.size)
                            if (end < 0) {
                                return
                            }
                            next.at = afterSeparator(end)
                            pending.addLast(next)
                            pending.addLast(Value(Span(at, end)))
                        }
                    }
                }
                is Value -> when (text[next.span.start]) {
                    QUOTE -> {
                        val start = frames.open()
                        decoded(next.span) { frames.put(it) }
                        frames.close(start)
                    }
                    OPEN_BRACE -> {
                        val members = TreeMap<ByteArray, Span>(BYTE_ORDER)
                        JsonObjectText.members(text, next.span.start, next.span.end) { nameStart, nameEnd, valueStart, valueEnd ->
                            val name = JsonObjectText.string(text, nameStart, nameEnd).orEmpty().toByteArray(Charsets.UTF_8)
                            members[name] = Span(valueStart, valueEnd)
                        }
                        for ((name, value) in members.descendingMap()) {
                            pending.addLast(Value(value))
                            pending.addLast(Name(name))
                        }
                    }
                    OPEN_BRACKET -> pending.addLast(Elements(skipWhitespace(next.span.start + 1), null))
                    NULL_START -> Unit
                    // A number or a boolean, as the text spells it.
                    else -> frames.frame(text, next.span.start, next.span.end - next.span.start)
                }
            }
        }
    }

    /** The role of a message, if it is a string, and its content, if it has one that is not null. */
    private class Message(val role: String?, val content: Span?)

    /** The message that the element at [element] is, or null if it is not an object. */
    private fun message(element: Span): Message? {
        if (text[element.start] != OPEN_BRACE) {
            return null
        }
        var role: Span? = null
        var content: Span? = null
        JsonObjectText.members(text, element.start, element.end) { nameStart, nameEnd, valueStart, valueEnd ->
            if (JsonObjectText.isName(text, nameStart, nameEnd, ROLE)) {
                role = Span(valueStart, valueEnd)
            } else if (JsonObjectText.isName(text, nameStart, nameEnd, CONTENT)) {
                content = Span(valueStart, valueEnd)
            }
        }
        return Message(role?.let { JsonObjectText.string(text, it.start, it.end) }, present(content))
    }

    /** The content of the first message of the array at [messages] whose role is one of [roles], or null. */
    private fun firstContent(messages: Span, roles: Set<String>): Span? {
        var content: Span? = null
        elements(messages) { element ->
            val message = message(element)
            if (message == null || message.role !in roles) {
                true
            } else {
                content = message.content
                false
            }
        }
        return content
    }

    /** Gives [visit] each element of the array at [array], in order, until it answers false. */
    private inline fun elements(array: Span, visit: (Span) -> Boolean) {
        var at = skipWhitespace(array.start + 1)
        while (text[at] != CLOSE_BRACKET) {
            val end = JsonObjectText.valueEnd(text, at, array.end)
            if (end < 0 || !visit(Span(at, end))) {
                return
            }
            at = afterSeparator(end)
        }
    }

    /** [span], or null for a member that is absent or null: one that is missing. */
    private fun present(span: Span?): Span? = span?.takeUnless { text[it.start] == NULL_START }

    private fun isArray(span: Span): Boolean = text[span.start] == OPEN_BRACKET

    /** The index of the next element of an array, or of the bracket that closes it, after an element that ends at [end]. */
    private fun afterSeparator(end: Int): Int {
        val at = skipWhitespace(end)
        return if (text[at] == COMMA) skipWhitespace(at + 1) else at
    }

    private fun skipWhitespace(from: Int): Int {
        var at = from
        while (text[at] == SPACE || text[at] == TAB || text[at] == LINE_FEED || text[at] == CARRIAGE_RETURN) {
            at++
        }
        return at
    }

    /**
     * Gives [take] each byte of what the JSON string at [span] spells, in
     * UTF-8 and in order, until it answers false. An escape for half of a
     * surrogate pair that has no other half spells U+FFFD, the replacement
     * character.
     */
    private inline fun decoded(span: Span, take: (Byte) -> Boolean) {
        var at = span.start + 1
        val end = span.end - 1
        while (at < end) {
            val byte = text[at]
            if (byte != BACKSLASH) {
                // The text is well-formed UTF-8 already.
                at++
                if (!take(byte)) {
                    return
                }
                continue
            }
            val escape = text[at + 1].toInt().toChar()
            at += 2
            val codePoint = when (escape) {
                'b' -> 0x08
                'f' -> 0x0c
                'n' -> 0x0a
                'r' -> 0x0d
                't' -> 0x09
                'u' -> {
                    val unit = hex4(at).toChar()
                    at += 4
                    when {
                        !unit.isSurrogate() -> unit.code
                        unit.isHighSurrogate() && at + 6 <= end && text[at] == BACKSLASH &&
                            text[at + 1] == LOWER_U && hex4(at + 2).toChar().isLowSurrogate() -> {
                            val low = hex4(at + 2).toChar()
                            at += 6
                            Character.toCodePoint(unit, low)
                        }
                        else -> REPLACEMENT
                    }
                }
                // A quote, a backslash or a slash, as itself.
                else -> escape.code
            }
            val more = when {
                codePoint < 0x80 -> take(codePoint.toByte())
                codePoint < 0x800 -> take((0xc0 or (codePoint shr 6)).toByte()) && take(continuation(codePoint))
                codePoint < 0x10000 ->
                    take((0xe0 or (codePoint shr 12)).toByte()) && take(continuation(codePoint shr 6)) && take(continuation(codePoint))
                else ->
                    take((0xf0 or (codePoint shr 18)).toByte()) && take(continuation(codePoint shr 12)) &&
                        take(continuation(codePoint shr 6)) && take(continuation(codePoint))
            }
            if (!more) {
                return
            }
        }
    }

    private fun continuation(bits: Int): Byte = (0x80 or (bits and 0x3f)).toByte()

    private fun hex4(at: Int): Int {
        var value = 0
        for (i in 0 until 4) {
            value = value * 16 + Character.digit(text[at + i].toInt(), 16)
        }
        return value
    }

    /**
     * The frames that one value is flattened into, within a budget of bytes.
     * Each scalar and each name is a frame: its length in [LENGTH_BYTES]
     * bytes, the most significant first, and then its bytes. A frame is
     * written only while the budget has room for more than its length, and
     * is cut to the room that is left; its length is that of the bytes that
     * are kept, so what lies past the budget changes nothing.
     */
    private class Frames(private val budget: Int) {
        private var bytes = ByteArray(minOf(budget, INITIAL_BYTES))
        private var size = 0

        /** How many bytes the next frame may carry. A frame is written only while it is positive. */
        val room: Int get() = budget - size - LENGTH_BYTES

        /** The frames that were written. */
        fun bytes(): ByteArray = bytes.copyOf(size)

        /** Writes a frame of [length] bytes of [source] from [offset], cut to the [room]. */
        fun frame(source: ByteArray, offset: Int, length: Int) {
            val start = open()
            val kept = minOf(length, budget - size)
            reserve(kept)
            System.arraycopy(source, offset, bytes, size, kept)
            size += kept
            close(start)
        }

        /** Starts a frame, whose bytes are then [put], and returns where it starts. */
        fun open(): Int {
            reserve(LENGTH_BYTES)
            val start = size
            size += LENGTH_BYTES
            return start
        }

        /** Adds [byte] to the frame that is open, and answers whether the budget takes another. */
        fun put(byte: Byte): Boolean {
            if (size == budget) {
                return false
            }
            reserve(1)
            bytes[size++] = byte
            return size < budget
        }

        /** Ends the frame that starts at [start]: its length is that of the bytes that it kept. */
        fun close(start: Int) {
            for (i in 0 until LENGTH_BYTES) {
                bytes[start + i] = ((size - start - LENGTH_BYTES) ushr (Byte.SIZE_BITS * (LENGTH_BYTES - 1 - i))).toByte()
            }
        }

        private fun reserve(more: Int) {
            if (size + more > bytes.size) {
                bytes = bytes.copyOf(maxOf(2 * bytes.size, size + more))
            }
        }
    }

    /**
     * The hints of a request to [path] whose root secret is [root]. Each
     * other argument is the value of that member of the body, or null if
     * the body has none.
     */
    private fun of(path: String, root: String, key: Span?, tools: Span?, messages: Span?, instructions: Span?, input: Span?, prompt: Span?): String {
        var system: Span? = null
        var user: Span? = null
        when {
            path.endsWith(CHAT_COMPLETIONS) -> present(messages)?.takeIf(::isArray)?.let { list ->
                system = firstContent(list, SYSTEM_ROLES)
                user = firstContent(list, USER_ROLES)
            }
            path.endsWith(COMPLETIONS) -> user = present(prompt)
            path.endsWith(RESPONSES) -> {
                system = present(instructions)
                val given = present(input)
                if (given != null && isArray(given)) {
                    user = firstContent(given, USER_ROLES)
                    system = system ?: firstContent(given, SYSTEM_ROLES)
                } else if (given != null && text[given.start] == QUOTE) {
                    user = given
                }
            }
        }
        val mac = Mac.getInstance(HMAC).apply { init(SecretKeySpec(UserCacheSecret.derive(root, KEY_DOMAIN), HMAC)) }
        // The partition's token covers nothing: it is one value for each root secret.
        val hints = StringBuilder(VERSION).append(member(mac, 'p', ByteArray(0)))
        val fields = listOf(
            'k' to key?.let { JsonObjectText.string(text, it.start, it.end) }.orEmpty().toByteArray(Charsets.UTF_8),
            't' to flattened(present(tools), FIELD_BYTES),
            's' to flattened(system, FIELD_BYTES),
            'u' to flattened(user, FIELD_BYTES),
            'c' to flattened(user, Int.MAX_VALUE),
        )
        for ((name, covered) in fields) {
            if (covered.isNotEmpty()) {
                hints.append(member(mac, name, covered))
            }
        }
        return hints.append(SIZE_MEMBER).append(text.size).toString()
    }

    /**
     * The member [name] with its token: the first [TOKEN_BYTES] bytes, in
     * lowercase hex, of the hash, under [mac]'s key, of the name, a zero
     * byte and what the token [covers].
     */
    private fun member(mac: Mac, name: Char, covers: ByteArray): String {
        mac.update(byteArrayOf(name.code.toByte(), 0))
        return "; $name=" + mac.doFinal(covers).copyOf(TOKEN_BYTES).joinToString("") { "%02x".format(it) }
    }

    internal companion object {
        /** How many bytes of the tools, of the system message and of the first user message a token covers, each for itself. */
        const val FIELD_BYTES: Int = 1024

        /** What leads the size of the body, the last member of the hints. */
        const val SIZE_MEMBER: String = "; n="

        private const val VERSION = "v=1"
        private const val KEY_DOMAIN = "tinfoil/client-cache-hints/v1"
        private const val HMAC = "HmacSHA256"
        private const val TOKEN_BYTES = 16

        /** How many bytes a length is written in. */
        private const val LENGTH_BYTES = 4

        /** How many bytes the frames of a value have room for at first. */
        private const val INITIAL_BYTES = 256

        private const val CHAT_COMPLETIONS = "/chat/completions"
        private const val COMPLETIONS = "/completions"
        private const val RESPONSES = "/responses"
        private const val ROLE = "role"
        private const val CONTENT = "content"

        /** Clients use either role for the system message. */
        private val SYSTEM_ROLES = setOf("system", "developer")
        private val USER_ROLES = setOf("user")

        /** What an escape for an unpaired surrogate spells. */
        private const val REPLACEMENT = 0xfffd

        private const val QUOTE = '"'.code.toByte()
        private const val BACKSLASH = '\\'.code.toByte()
        private const val LOWER_U = 'u'.code.toByte()
        private const val OPEN_BRACE = '{'.code.toByte()
        private const val OPEN_BRACKET = '['.code.toByte()
        private const val CLOSE_BRACKET = ']'.code.toByte()
        private const val NULL_START = 'n'.code.toByte()
        private const val COMMA = ','.code.toByte()
        private const val SPACE = ' '.code.toByte()
        private const val TAB = '\t'.code.toByte()
        private const val LINE_FEED = '\n'.code.toByte()
        private const val CARRIAGE_RETURN = '\r'.code.toByte()

        /** Byte strings in the order of their bytes, each read as a number from 0 to 255. */
        private val BYTE_ORDER = Comparator<ByteArray> { a, b ->
            var order = 0
            var i = 0
            while (order == 0 && i < a.size && i < b.size) {
                order = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
                i++
            }
            if (order != 0) order else a.size - b.size
        }

        /**
         * The value of the cache hints of a request to [path] whose root
         * secret is [root]: `v=1`, the tokens, and the size of [text] in
         * bytes.
         *
         * [text] is the request's body as its caller gave it, one JSON
         * object that the strict scanner accepted, and each [Span] is the
         * value of that top-level member of it, or null if it has none.
         * Which members are the system message and the first user message
         * depends on the endpoint that [path], the path as the server reads
         * it, ends with.
         */
        fun of(
            text: ByteArray,
            path: String,
            root: String,
            promptCacheKey: Span?,
            tools: Span?,
            messages: Span?,
            instructions: Span?,
            input: Span?,
            prompt: Span?,
        ): String = CacheHints(text).of(path, root, promptCacheKey, tools, messages, instructions, input, prompt)
    }
}
