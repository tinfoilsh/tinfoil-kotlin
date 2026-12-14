package sh.tinfoil.internal.gateway

import sh.tinfoil.internal.transport.JsonObjectText
import java.io.ByteArrayOutputStream
import java.util.TreeMap

/** A JSON value by where it is in a text: from [start] up to [end]. */
internal class Span(val start: Int, val end: Int)

/**
 * What a request's cache prefix is the keyed hash of.
 *
 * A prefix covers what Tinfoil's inference router keys a request on, under
 * the router's bounds, so that the gateway keeps on one replica the requests
 * that a router keeps on one: the `prompt_cache_key`, and the tools, the
 * system message and the first user message within one window of
 * [WINDOW_BYTES] between the three. As with the router, only a request with
 * a `prompt_cache_key`, or with a prompt of at least [MIN_PROMPT_BYTES], has
 * one.
 *
 * The values are read where they lie, in a text that the strict scanner has
 * accepted as one JSON object, and nesting is followed with a stack of its
 * own rather than the thread's. Nothing of a value is copied but its names
 * and what the window takes, so a long prompt costs a scan and no memory.
 */
internal class CachePrefix private constructor(private val text: ByteArray) {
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
     * Flattens the value at [span] into [window], as far as it has room: an
     * array's elements in order, and an object's members in the ascending
     * byte order of their names, each name before its value, where the last
     * of the members that share a name is the one that counts. Of an
     * object, only the [MAX_FRAMES] members with the least names are read:
     * no more are ever written.
     */
    private fun flatten(span: Span?, window: Window) {
        val pending = ArrayDeque<Pending>()
        if (span != null) {
            pending.addLast(Value(span))
        }
        while (window.room > 0) {
            when (val next = pending.removeLastOrNull() ?: return) {
                is Name -> window.frame(next.bytes, 0, next.bytes.size)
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
                        val start = window.open()
                        decoded(next.span) { window.put(it) }
                        window.close(start)
                    }
                    OPEN_BRACE -> {
                        val members = TreeMap<ByteArray, Span>(BYTE_ORDER)
                        JsonObjectText.members(text, next.span.start, next.span.end) { nameStart, nameEnd, valueStart, valueEnd ->
                            val name = JsonObjectText.string(text, nameStart, nameEnd).orEmpty().toByteArray(Charsets.UTF_8)
                            members[name] = Span(valueStart, valueEnd)
                            if (members.size > MAX_FRAMES) {
                                members.pollLastEntry()
                            }
                        }
                        for ((name, value) in members.descendingMap()) {
                            pending.addLast(Value(value))
                            pending.addLast(Name(name))
                        }
                    }
                    OPEN_BRACKET -> pending.addLast(Elements(skipWhitespace(next.span.start + 1), null))
                    NULL_START -> Unit
                    // A number or a boolean, as the text spells it.
                    else -> window.frame(text, next.span.start, next.span.end - next.span.start)
                }
            }
        }
    }

    /**
     * A container whose size is being summed: the sizes of an object's
     * members by their names, where a later member takes the place of an
     * earlier one of its name, or the sum of an array's elements.
     */
    private class Measured(val members: HashMap<String, Int>?) {
        var sum = 0

        /** The name of the member whose value comes next, once it is read. */
        var name: String? = null
    }

    /**
     * The size of the value at [span]: the number of bytes, in UTF-8, of
     * the strings in it at any depth, where the last of the members of an
     * object that share a name is the one that counts. Names, numbers,
     * booleans and null count nothing. The text is read once, whatever its
     * nesting.
     */
    private fun size(span: Span?): Int {
        if (span == null) {
            return 0
        }
        val open = ArrayList<Measured>()
        var total = 0
        var at = span.start
        while (at < span.end) {
            // The size of a value that ends here, or -1 if none does.
            var ended = -1
            when (text[at]) {
                QUOTE -> {
                    val end = stringEnd(at)
                    val container = open.lastOrNull()
                    if (container?.members != null && container.name == null) {
                        container.name = JsonObjectText.string(text, at, end).orEmpty()
                    } else {
                        ended = 0
                        decoded(Span(at, end)) {
                            ended++
                            true
                        }
                    }
                    at = end
                }
                OPEN_BRACE -> {
                    open += Measured(HashMap())
                    at++
                }
                OPEN_BRACKET -> {
                    open += Measured(null)
                    at++
                }
                CLOSE_BRACE, CLOSE_BRACKET -> {
                    val closed = open.removeAt(open.lastIndex)
                    ended = closed.members?.values?.sum() ?: closed.sum
                    at++
                }
                COMMA, COLON, SPACE, TAB, LINE_FEED, CARRIAGE_RETURN -> at++
                // A number, a boolean or null.
                else -> {
                    while (at < span.end && !endsToken(text[at])) {
                        at++
                    }
                    ended = 0
                }
            }
            if (ended >= 0) {
                val container = open.lastOrNull()
                val members = container?.members
                when {
                    container == null -> total = ended
                    members == null -> container.sum += ended
                    else -> {
                        members[container.name.orEmpty()] = ended
                        container.name = null
                    }
                }
            }
        }
        return total
    }

    /**
     * The size of the `content` of each element of the list of messages at
     * [span] that is an object, summed until it reaches [enough], or the
     * size of the value itself if it is not an array.
     */
    private fun contentSize(span: Span?, enough: Int): Int {
        if (span == null || !isArray(span)) {
            return size(span)
        }
        var total = 0
        elements(span) { element ->
            total += size(message(element)?.content)
            total < enough
        }
        return total
    }

    /** The index after the string that starts at [start]. */
    private fun stringEnd(start: Int): Int {
        var at = start + 1
        while (text[at] != QUOTE) {
            // What follows a backslash is not the string's end.
            at += if (text[at] == BACKSLASH) 2 else 1
        }
        return at + 1
    }

    private fun endsToken(byte: Byte): Boolean =
        byte == COMMA || byte == CLOSE_BRACE || byte == CLOSE_BRACKET || byte == SPACE || byte == TAB ||
            byte == LINE_FEED || byte == CARRIAGE_RETURN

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
     * The window that the tools, the system message and the first user
     * message are flattened into, one after the other. Each scalar and each
     * name is a frame: its length in [LENGTH_BYTES] bytes, the most
     * significant first, and then its bytes. A frame is written only while
     * the window has room for more than its length, and is cut to the room
     * that is left; its length is that of the bytes that are kept, so what
     * lies past the window changes nothing.
     */
    private class Window {
        private val bytes = ByteArray(WINDOW_BYTES)

        /** How many bytes of the window are written. */
        var size = 0
            private set

        /** How many bytes the next frame may carry. A frame is written only while it is positive. */
        val room: Int get() = WINDOW_BYTES - size - LENGTH_BYTES

        /** The bytes that were written from [from] on. */
        fun since(from: Int): ByteArray = bytes.copyOfRange(from, size)

        /** Writes a frame of [length] bytes of [source] from [offset], cut to the [room]. */
        fun frame(source: ByteArray, offset: Int, length: Int) {
            val start = open()
            val kept = minOf(length, WINDOW_BYTES - size)
            System.arraycopy(source, offset, bytes, size, kept)
            size += kept
            close(start)
        }

        /** Starts a frame, whose bytes are then [put], and returns where it starts. */
        fun open(): Int {
            val start = size
            size += LENGTH_BYTES
            return start
        }

        /** Adds [byte] to the frame that is open, and answers whether the window takes another. */
        fun put(byte: Byte): Boolean {
            if (size == WINDOW_BYTES) {
                return false
            }
            bytes[size++] = byte
            return size < WINDOW_BYTES
        }

        /** Ends the frame that starts at [start]: its length is that of the bytes that it kept. */
        fun close(start: Int) {
            writeLength(bytes, start, size - start - LENGTH_BYTES)
        }
    }

    /**
     * The bytes that the prefix of a request to [path] is the keyed hash
     * of, or null for a request that has no prefix. Each argument is the
     * value of that member of the body, or null if the body has none.
     */
    private fun input(path: String, key: Span?, tools: Span?, messages: Span?, instructions: Span?, input: Span?, prompt: Span?): ByteArray? {
        val cacheKey = key?.let { JsonObjectText.string(text, it.start, it.end) }.orEmpty().toByteArray(Charsets.UTF_8)
        val givenTools = present(tools)
        var system: Span? = null
        var user: Span? = null
        // The prompt, for its size: a value whose strings all count, and a
        // list of messages, whose contents count.
        var whole: Span? = null
        var list: Span? = null
        when {
            path.endsWith(CHAT_COMPLETIONS) -> {
                list = present(messages)
                if (list != null && isArray(list)) {
                    system = firstContent(list, SYSTEM_ROLES)
                    user = firstContent(list, USER_ROLES)
                }
            }
            path.endsWith(COMPLETIONS) -> {
                user = present(prompt)
                whole = user
            }
            path.endsWith(RESPONSES) -> {
                system = present(instructions)
                whole = system
                list = present(input)
                user = when {
                    list == null -> null
                    isArray(list) -> firstContent(list, USER_ROLES)
                    text[list.start] == QUOTE -> list
                    else -> null
                }
            }
        }
        if (cacheKey.isEmpty()) {
            if (givenTools == null && system == null && user == null) {
                return null
            }
            var promptSize = size(givenTools) + size(whole)
            if (promptSize < MIN_PROMPT_BYTES) {
                promptSize += contentSize(list, MIN_PROMPT_BYTES - promptSize)
            }
            if (promptSize < MIN_PROMPT_BYTES) {
                return null
            }
        }
        val window = Window()
        val out = ByteArrayOutputStream()
        writeFramed(out, cacheKey)
        for (field in arrayOf(givenTools, system, user)) {
            val from = window.size
            flatten(field, window)
            writeFramed(out, window.since(from))
        }
        return out.toByteArray()
    }

    internal companion object {
        /** How many bytes the tools, the system message and the first user message are covered for, between the three. */
        const val WINDOW_BYTES: Int = 1024

        /** The least size of a prompt that has a prefix without a `prompt_cache_key`. */
        const val MIN_PROMPT_BYTES: Int = 4096

        /** How many bytes a length is written in. */
        private const val LENGTH_BYTES = 4

        /** More frames than a window takes, since each has its length: no more members of one object are ever written. */
        private const val MAX_FRAMES = WINDOW_BYTES / LENGTH_BYTES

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
        private const val CLOSE_BRACE = '}'.code.toByte()
        private const val OPEN_BRACKET = '['.code.toByte()
        private const val CLOSE_BRACKET = ']'.code.toByte()
        private const val NULL_START = 'n'.code.toByte()
        private const val COMMA = ','.code.toByte()
        private const val COLON = ':'.code.toByte()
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
         * The bytes that the cache prefix of a request to [path] is the
         * keyed hash of, or null for a request that has none: one without a
         * `prompt_cache_key` whose prompt is shorter than
         * [MIN_PROMPT_BYTES], or that has none of the tools, a system
         * message and a first user message.
         *
         * [text] is the request's body, one JSON object that the strict
         * scanner accepted, and each [Span] is the value of that top-level
         * member of it, or null if it has none. Which members are the
         * system message, the user message and the prompt depends on the
         * endpoint that [path], the path as the server reads it, ends with.
         */
        fun input(
            text: ByteArray,
            path: String,
            promptCacheKey: Span?,
            tools: Span?,
            messages: Span?,
            instructions: Span?,
            input: Span?,
            prompt: Span?,
        ): ByteArray? = CachePrefix(text).input(path, promptCacheKey, tools, messages, instructions, input, prompt)

        /** Writes [content] behind its length. */
        private fun writeFramed(out: ByteArrayOutputStream, content: ByteArray) {
            val length = ByteArray(LENGTH_BYTES)
            writeLength(length, 0, content.size)
            out.write(length)
            out.write(content)
        }

        /** Writes [length] at [at], the most significant byte first. */
        private fun writeLength(into: ByteArray, at: Int, length: Int) {
            for (i in 0 until LENGTH_BYTES) {
                into[at + i] = (length ushr (Byte.SIZE_BITS * (LENGTH_BYTES - 1 - i))).toByte()
            }
        }
    }
}
