package sh.tinfoil.internal.gateway

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okio.Buffer
import sh.tinfoil.internal.transport.JsonObjectText
import sh.tinfoil.testing.hex
import sh.tinfoil.testing.hkdfSha256
import sh.tinfoil.testing.hmacSha256
import sh.tinfoil.testing.sentCacheSalt
import sh.tinfoil.testing.sentCacheSecret
import java.io.ByteArrayOutputStream
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A request's cache hints: what each token covers, and which requests have which. */
class CacheHintsTest {
    private fun prepare(body: String, path: String = CHAT, secret: String = SECRET): PreparedRequest = runBlocking {
        val request = Request.Builder().url("https://gateway.example$path")
            .post(body.toByteArray().toRequestBody("application/json".toMediaType())).build()
        GatewayRequest.prepare(request, secret)
    }

    /** The cache hints that a request with [body] to [path] carries, or null. */
    private fun headerOf(body: String, path: String = CHAT, secret: String = SECRET): String? =
        prepare(body, path, secret).request.header(GatewayRequest.CACHE_HINTS_HEADER)

    /** The members of those hints, by their letters. */
    private fun hintsOf(body: String, path: String = CHAT, secret: String = SECRET): Map<String, String> =
        headerOf(body, path, secret)!!.split("; ").associate { it.substringBefore('=') to it.substringAfter('=') }

    /** [content] behind its length in four bytes, the most significant first. */
    private fun lp(content: ByteArray): ByteArray = byteArrayOf(
        (content.size ushr 24).toByte(), (content.size ushr 16).toByte(), (content.size ushr 8).toByte(), content.size.toByte(),
    ) + content

    private fun lp(content: String): ByteArray = lp(content.toByteArray())

    /** The token of the member [name] that covers [input], worked out here, under the key that HKDF derives from [secret]. */
    private fun token(name: Char, input: ByteArray, secret: String = SECRET): String =
        hmacSha256(hkdfSha256(secret, "tinfoil/client-cache-hints/v1"), byteArrayOf(name.code.toByte(), 0) + input).copyOf(16).hex()

    private fun chat(tools: String, system: String, user: String, rest: String = ""): String =
        """{"model":"test-model","tools":$tools,"messages":[{"role":"system","content":"$system"},""" +
            """{"role":"user","content":"$user"}$rest]}"""

    // The shared vectors.

    @Test
    fun theHintsAndTheBodyAreThoseOfTheSharedVectors() {
        val all = """{"model":"test-model","prompt_cache_key":"spec","tools":[{"strict":true,"name":"f","n":1.5}],""" +
            """"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}"""
        assertEquals(174, all.length)
        val prepared = prepare(all)
        assertEquals("v=1; $P; $K; $T; $S; $U; $C; n=174", prepared.request.header(GatewayRequest.CACHE_HINTS_HEADER))
        assertEquals(
            all.dropLast(1) + ""","user_cache_secret":"$SENT_SECRET","cache_salt":"$SENT_SALT"}""",
            Buffer().also { prepared.request.body!!.writeTo(it) }.readUtf8(),
        )
        // Each token is the keyed hash of its letter, a zero byte and what it covers.
        assertEquals(
            mapOf(
                "v" to "1",
                "p" to token('p', ByteArray(0)),
                "k" to token('k', "spec".toByteArray()),
                "t" to token('t', lp("n") + lp("1.5") + lp("name") + lp("f") + lp("strict") + lp("true")),
                "s" to token('s', lp("sys")),
                "u" to token('u', lp("hello")),
                "c" to token('c', lp("hello")),
                "n" to "174",
            ),
            hintsOf(all),
        )

        // A first user message of 2000 bytes: its start within the budget, and the whole of it.
        val words = "word ".repeat(400)
        val long = """{"model":"test-model","messages":[{"role":"user","content":"$words"}]}"""
        assertEquals("v=1; $P; u=5e9ba26abd879cd7f132ab411c54cb89; c=b2ba624e9fd5a2fa25182d000a0c3017; n=2064", headerOf(long))
        assertEquals(token('u', lp(words.substring(0, CacheHints.FIELD_BYTES - 4))), hintsOf(long)["u"])
        assertEquals(token('c', lp(words)), hintsOf(long)["c"])
    }

    @Test
    fun eachKindOfRequestHasTheHintsOfTheSharedFixtures() {
        val hello = """{"role":"user","content":"hello"}"""
        val lookup = """{"type":"function","function":{"name":"lookup","description":"Look a word up.","parameters":{"type":"object","properties":{}}}}"""
        val lookups = (0..2).joinToString(",") {
            """{"type":"function","function":{"name":"lookup_$it","description":"${"Look a word up in dictionary $it. ".repeat(16)}",""" +
                """"parameters":{"type":"object","properties":{}}}}"""
        }
        val fixtures = listOf(
            // Each token alone, with the partition's.
            Triple(CHAT, """{"model":"test-model","messages":[]}""", "v=1; $P; n=36"),
            Triple(CHAT, """{"model":"test-model","prompt_cache_key":"spec","messages":[]}""", "v=1; $P; $K; n=62"),
            Triple(CHAT, """{"model":"test-model","tools":[$lookup],"messages":[]}""", "v=1; $P; t=9dbdca2a980b22d40987b4c1ffdb2d68; n=174"),
            Triple(CHAT, """{"model":"test-model","messages":[{"role":"system","content":"sys"}]}""", "v=1; $P; $S; n=69"),
            Triple(CHAT, """{"model":"test-model","messages":[$hello]}""", "v=1; $P; $U; $C; n=69"),
            // A field that is missing, or that flattens to nothing.
            Triple(
                CHAT,
                """{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"system","content":"sys"},$hello]}""",
                "v=1; $P; $K; $S; $U; $C; n=129",
            ),
            Triple(
                CHAT,
                """{"model":"test-model","prompt_cache_key":"","tools":[],"messages":[{"role":"system","content":null},$hello]}""",
                "v=1; $P; $U; $C; n=135",
            ),
            Triple(CHAT, """{"model":"test-model","prompt_cache_key":7,"messages":[$hello]}""", "v=1; $P; $U; $C; n=90"),
            // An empty string is a value: its token covers a frame without content.
            Triple(
                CHAT,
                """{"model":"test-model","messages":[{"role":"system","content":""},$hello]}""",
                "v=1; $P; s=8668325156c9250d544536b60537cfb3; $U; $C; n=100",
            ),
            // A field that is longer than its budget takes nothing from the next one.
            Triple(
                CHAT,
                """{"model":"test-model","tools":[$lookups],"messages":[{"role":"system","content":"sys"},$hello]}""",
                "v=1; $P; t=899b9a21877a6d5f7cc47d8fbf068226; $S; $U; $C; n=1994",
            ),
            Triple(
                CHAT,
                """{"model":"test-model","messages":[{"role":"system","content":"${"rule ".repeat(600)}"},$hello]}""",
                "v=1; $P; s=33ff153203ddce91f30f3e4de6910541; $U; $C; n=3100",
            ),
            // The three shapes of a Responses body.
            Triple(
                RESPONSES,
                """{"model":"test-model","instructions":"sys","input":[{"role":"developer","content":"other"},$hello]}""",
                "v=1; $P; $S; $U; $C; n=126",
            ),
            Triple(RESPONSES, """{"model":"test-model","input":[{"role":"developer","content":"sys"},$hello]}""", "v=1; $P; $S; $U; $C; n=103"),
            Triple(
                RESPONSES,
                """{"model":"test-model","instructions":null,"input":[$hello,{"role":"system","content":"sys"},{"role":"developer","content":"other"}]}""",
                "v=1; $P; $S; $U; $C; n=159",
            ),
            Triple(RESPONSES, """{"model":"test-model","input":"hello"}""", "v=1; $P; $U; $C; n=38"),
            Triple(COMPLETIONS, """{"model":"test-model","prompt":"hello"}""", "v=1; $P; $U; $C; n=39"),
            // Either role names the system message, and a path may have a prefix.
            Triple(CHAT, """{"model":"test-model","messages":[{"role":"developer","content":"sys"},$hello]}""", "v=1; $P; $S; $U; $C; n=106"),
            Triple("/proxy/chat/completions", """{"model":"test-model","messages":[$hello]}""", "v=1; $P; $U; $C; n=69"),
            // A later turn, another model and another order of an object's members change the size alone.
            Triple(
                CHAT,
                """{"temperature":0.2,"model":"another-model","prompt_cache_key":"spec","tools":[{"name":"f","n":1.5,"strict":true}],""" +
                    """"messages":[{"role":"system","content":"sys"},$hello,{"role":"assistant","content":"hi"},{"role":"user","content":"and then?"}]}""",
                "v=1; $P; $K; $T; $S; $U; $C; n=269",
            ),
            Triple(
                CHAT,
                """{"model":"test-model","tools":[{"name":"f","ratio":1.50e0,"seed":12345678901234567890}],"messages":[$hello]}""",
                "v=1; $P; t=f3e9c604443eeb9fe69f5ac32b0df0dd; $U; $C; n=135",
            ),
            Triple(
                CHAT,
                """{"model":"test-model","messages":[{"role":"user","content":[{"type":"text","text":"hello"},{"type":"text","text":"world"}]}]}""",
                "v=1; $P; u=04d4348f2e5f386576e3949cadb5ddde; c=a50aa66363ed4b64163da53babd9827e; n=125",
            ),
            // Where the budget ends: after a frame, inside a second one, and inside a character.
            Triple(
                COMPLETIONS,
                """{"model":"test-model","prompt":["${"a".repeat(1016)}","b"]}""",
                "v=1; $P; u=c1584d2666d23298235f9e262f1399b3; c=c79ae848df2f9ea950ece52276a18bf5; n=1056",
            ),
            Triple(
                COMPLETIONS,
                """{"model":"test-model","prompt":["${"a".repeat(1015)}","bc"]}""",
                "v=1; $P; u=01fa846d8884961fdae4000b3b8b2815; c=4afa785becc22f61344180f395279c89; n=1056",
            ),
            Triple(
                CHAT,
                """{"model":"test-model","messages":[{"role":"user","content":"${"a".repeat(1019)}${"\u00e9"}z"}]}""",
                "v=1; $P; u=1c2dbb47c96c6e50f35e5bfe6d8271df; c=9bf179f426972a780936ed6acb634e18; n=1086",
            ),
            // What the caller wrote for the secret or the salt changes nothing but the size.
            Triple(CHAT, """{"model":"test-model","cache_salt":"caller-salt","messages":[$hello]}""", "v=1; $P; $U; $C; n=96"),
            Triple(CHAT, """{"model":"test-model","user_cache_secret":"","messages":[$hello]}""", "v=1; $P; $U; $C; n=92"),
            Triple(CHAT, """{"model":"test-model","user_cache_secret":7,"messages":[$hello]}""", "v=1; $P; $U; $C; n=91"),
        )
        for ((path, body, expected) in fixtures) {
            val prepared = prepare(body, path)
            assertEquals(expected, prepared.request.header(GatewayRequest.CACHE_HINTS_HEADER), body.take(200))
            assertEquals(expected, prepared.cacheHints, body.take(200))
            assertEquals(expected, fromTree(body, path, SECRET), "by the rules as they are written down: ${body.take(200)}")
            val sent = Json.parseToJsonElement(Buffer().also { prepared.request.body!!.writeTo(it) }.readUtf8()).jsonObject
            assertEquals(JsonPrimitive(SENT_SECRET), sent["user_cache_secret"], body.take(200))
            assertEquals(JsonPrimitive(SENT_SALT), sent["cache_salt"], body.take(200))
        }
    }

    @Test
    fun aSecretOfTheBodysOwnKeysTheHintsAndTheTwoMembers() {
        val body = """{"model":"test-model","user_cache_secret":"caller-secret","messages":[{"role":"user","content":"hello"}]}"""
        val prepared = prepare(body)
        assertEquals(
            "v=1; p=96f672e71f7fa02128d81fabc7801905; u=cf5c904624e953db49539030eef33813; c=7be92938aa5fc77e498ab3c437baeb4d; n=105",
            prepared.cacheHints,
        )
        assertEquals(
            """{"model":"test-model","user_cache_secret":"Jibuw_wNvK28zqAh_9574GMrWImuWxyQlLYeDjiM8io",""" +
                """"messages":[{"role":"user","content":"hello"}],"cache_salt":"_hQA1NEVjP6qj5RKjRbMnGLFgtOrjrPfz7_F41FzHZA"}""",
            Buffer().also { prepared.request.body!!.writeTo(it) }.readUtf8(),
        )
        // Another secret of the client's does the same: every token differs.
        val mine = hintsOf(body.replace(""""user_cache_secret":"caller-secret",""", ""))
        val theirs = hintsOf(body)
        val other = hintsOf(body.replace(""""user_cache_secret":"caller-secret",""", ""), secret = "caller-secret")
        assertEquals(theirs - "n", other - "n")
        for (name in listOf("p", "u", "c")) {
            assertNotEquals(mine[name], theirs[name], name)
            assertEquals(token(name.single(), if (name == "p") ByteArray(0) else lp("hello"), "caller-secret"), theirs[name], name)
        }
    }

    @Test
    fun aRequestThatTakesNoScopeHasNoHints() {
        val embeddings = prepare("""{"model":"test-model","input":"hello","user_cache_secret":"caller-secret"}""", "/v1/embeddings")
        assertNull(embeddings.request.header(GatewayRequest.CACHE_HINTS_HEADER))
        assertEquals("", embeddings.cacheHints)
        assertEquals(
            """{"model":"test-model","input":"hello","user_cache_secret":"caller-secret"}""",
            Buffer().also { embeddings.request.body!!.writeTo(it) }.readUtf8(),
        )
        assertEquals("test-model", embeddings.model)

        val array = prepare("""["hello"]""")
        assertNull(array.request.header(GatewayRequest.CACHE_HINTS_HEADER))
        assertEquals("""["hello"]""", Buffer().also { array.request.body!!.writeTo(it) }.readUtf8())
    }

    // What each token covers.

    @Test
    fun eachFieldHasATokenAndABudgetOfItsOwn() {
        val base = hintsOf(chat("""[{"name":"lookup"}]""", "be brief", "first question"))
        val changes = mapOf(
            setOf("t") to chat("""[{"name":"search"}]""", "be brief", "first question"),
            setOf("s") to chat("""[{"name":"lookup"}]""", "be thorough", "first question"),
            setOf("u", "c") to chat("""[{"name":"lookup"}]""", "be brief", "another question"),
            setOf("k") to """{"prompt_cache_key":"tenant-a",""" + chat("""[{"name":"lookup"}]""", "be brief", "first question").substring(1),
        )
        for ((changed, body) in changes) {
            val hints = hintsOf(body)
            for (name in listOf("p", "k", "t", "s", "u", "c")) {
                assertEquals(name !in changed, base[name] == hints[name], "$name of $body")
            }
        }

        // Tools and a system message that are longer than a budget leave the
        // user message its own: different first messages have different tokens.
        val long = "x".repeat(2 * CacheHints.FIELD_BYTES)
        val one = hintsOf(chat("\"$long\"", long, "one question"))
        val another = hintsOf(chat("\"$long\"", long, "another question"))
        assertEquals(one["t"], another["t"])
        assertEquals(one["s"], another["s"])
        assertNotEquals(one["u"], another["u"])
        assertNotEquals(one["c"], another["c"])

        // First messages that differ only past the budget share the token of
        // their start, and not the token of the whole.
        val start = "y".repeat(CacheHints.FIELD_BYTES)
        val first = hintsOf(chat("null", "sys", "$start one"))
        val second = hintsOf(chat("null", "sys", "$start two"))
        assertEquals(first["u"], second["u"])
        assertNotEquals(first["c"], second["c"])
        assertEquals(token('c', lp("$start one")), first["c"])
    }

    @Test
    fun aFrameIsCutToTheRoomThatIsLeftAndNotWrittenWithoutRoom() {
        fun user(vararg parts: String) = hintsOf("""{"model":"m","prompt":[${parts.joinToString(",") { "\"$it\"" }}]}""", COMPLETIONS)
        val budget = CacheHints.FIELD_BYTES
        // Five bytes are left after the first frame: a length and one byte.
        assertEquals(token('u', lp("a".repeat(budget - 9)) + lp("b")), user("a".repeat(budget - 9), "bc")["u"])
        for (left in 0..4) {
            val first = "a".repeat(budget - 4 - left)
            assertEquals(token('u', lp(first)), user(first, "", "b")["u"], "$left bytes are left: not even an empty text is written")
            assertEquals(token('c', lp(first) + lp("") + lp("b")), user(first, "", "b")["c"], "the whole message has no budget")
        }
        assertEquals(token('u', lp("a".repeat(budget - 4))), user("a".repeat(3 * budget))["u"])

        // The cut is of bytes: a text of two-byte characters is cut inside one,
        // and the same text written with escapes is cut at the same byte.
        val accents = "\u00e9".repeat(600)
        val cut = ("a" + accents).toByteArray().copyOf(budget - 4)
        assertEquals(0xc3.toByte(), cut.last())
        assertEquals(token('u', lp(cut)), user("a$accents")["u"])
        assertEquals(user("a$accents")["u"], user("a" + "\\u00e9".repeat(600))["u"])
    }

    @Test
    fun anObjectsMembersAreFlattenedInTheByteOrderOfTheirNamesAndTheLastOfARepeatedNameCounts() {
        // In UTF-8, U+FFFF sorts before a character beyond it; in UTF-16 it would not.
        val body = "{\"model\":\"m\",\"tools\":{\"\ud83d\ude00\":1,\"\uffff\":2,\"z\":3,\"\u00e9\":4,\"\":5,\"Z\":6,\"za\":7}}"
        assertEquals(
            token(
                't',
                lp("") + lp("5") + lp("Z") + lp("6") + lp("z") + lp("3") + lp("za") + lp("7") +
                    lp("\u00e9") + lp("4") + lp("\uffff") + lp("2") + lp("\ud83d\ude00") + lp("1"),
            ),
            hintsOf(body)["t"],
        )
        assertEquals(
            token('t', lp("a") + lp("last") + lp("b") + lp("2")),
            hintsOf("""{"model":"m","tools":{"b":1,"a":"first","b":2,"\u0061":"last"}}""")["t"],
        )
        // Of an object with more members than a budget has room for, the
        // members with the least names are the ones that are written: here
        // 78 of them, in 13 bytes each, and the name of the next.
        val names = (0 until 2_000).map { "n%04d".format(it) }
        val members = names.shuffled(Random(20261216)).joinToString(",") { "\"$it\":\"\"" }
        val written = ByteArrayOutputStream().also { out -> names.take(78).forEach { out.write(lp(it) + lp("")) } }.toByteArray()
        assertEquals(token('t', written + lp(names[78])), hintsOf("""{"model":"m","tools":{$members}}""")["t"])
    }

    @Test
    fun whatIsNotAScalarOrAContainerOfOneFlattensToNothing() {
        assertEquals(
            token('t', lp("a") + lp("b") + lp("false") + lp("c") + lp("d") + lp("x") + lp("e") + lp("")),
            hintsOf("""{"model":"m","tools":[null,[],{},[[null,[]]],{"a":null,"b":false,"c":{},"d":["x"],"e":""}]}""")["t"],
        )
        for (nothing in listOf("null", "[]", "{}", "[[],{}]", "[null]")) {
            assertEquals(setOf("v", "p", "n"), hintsOf("""{"model":"m","tools":$nothing,"messages":$nothing}""").keys, nothing)
        }
    }

    @Test
    fun aStringIsFlattenedAsItsEscapesSpellIt() {
        val written = """"a\"b\\c\/d\b\f\n\r\t\u0041\u00e9\u4e2d\ud83d\ude00\ud800x\udc00\ud83d\u0041\ud83d\ud83d\ude00""""
        val spelled = "a\"b\\c/d\b\u000c\n\r\tA\u00e9\u4e2d\ud83d\ude00\ufffdx\ufffd\ufffdA\ufffd\ud83d\ude00"
        assertEquals(token('t', lp(spelled)), hintsOf("""{"model":"m","tools":$written}""")["t"])
        // The key is read the same way, and has no budget.
        val key = "k\u00e9".repeat(CacheHints.FIELD_BYTES)
        assertEquals(
            token('k', key.toByteArray()),
            hintsOf("""{"model":"m","prompt_cache_key":"${"k\\u00e9".repeat(CacheHints.FIELD_BYTES)}"}""")["k"],
        )
    }

    @Test
    fun deepNestingIsFollowedWithoutTheThreadsStack() {
        val depth = JsonObjectText.MAX_DEPTH - 2
        val arrays = "[".repeat(depth) + "\"deep\"" + "]".repeat(depth)
        assertEquals(token('t', lp("deep")), hintsOf("""{"model":"m","tools":$arrays}""")["t"])

        // Each level of an object writes its name: a budget ends the
        // descent, and the whole message goes all the way down.
        val objects = "{\"a\":".repeat(depth) + "1" + "}".repeat(depth)
        fun levels(count: Int) = ByteArrayOutputStream().also { out -> repeat(count) { out.write(lp("a")) } }.toByteArray()
        val hints = hintsOf("""{"model":"m","prompt":$objects}""", COMPLETIONS)
        assertEquals(token('u', levels((CacheHints.FIELD_BYTES - 4) / 5)), hints["u"])
        assertEquals(token('c', levels(depth) + lp("1")), hints["c"])
    }

    /** The hints of [body], from a parsed tree of it, by the rules as they are written down. */
    private fun fromTree(body: String, path: String, secret: String): String {
        val fields = Json.parseToJsonElement(body).jsonObject
        fun present(name: String): JsonElement? = fields[name]?.takeUnless { it is JsonNull }
        fun text(element: JsonElement?): String? = (element as? JsonPrimitive)?.takeIf { it.isString }?.content
        fun firstContent(messages: JsonArray, vararg roles: String): JsonElement? =
            messages.firstOrNull { it is JsonObject && text(it["role"]) in roles }?.let { (it as JsonObject)["content"] }
                ?.takeUnless { it is JsonNull }
        fun flat(field: JsonElement?, budget: Int): ByteArray {
            val frames = ByteArrayOutputStream()
            fun frame(content: ByteArray) {
                val room = budget - frames.size() - 4
                if (room > 0) {
                    frames.write(lp(content.copyOf(minOf(content.size, room))))
                }
            }
            fun flatten(element: JsonElement?) {
                when (element) {
                    is JsonNull, null -> Unit
                    is JsonPrimitive -> frame(element.content.toByteArray())
                    is JsonArray -> element.forEach { flatten(it) }
                    is JsonObject -> for (name in element.keys.sortedWith(UTF8_ORDER)) {
                        frame(name.toByteArray())
                        flatten(element[name])
                    }
                }
            }
            flatten(field)
            return frames.toByteArray()
        }

        var system: JsonElement? = null
        var user: JsonElement? = null
        when {
            path.endsWith("/chat/completions") -> (present("messages") as? JsonArray)?.let { messages ->
                system = firstContent(messages, "system", "developer")
                user = firstContent(messages, "user")
            }
            path.endsWith("/completions") -> user = present("prompt")
            path.endsWith("/responses") -> {
                system = present("instructions")
                val input = present("input")
                if (input is JsonArray) {
                    user = firstContent(input, "user")
                    system = system ?: firstContent(input, "system", "developer")
                } else if (text(input) != null) {
                    user = input
                }
            }
        }
        val members = listOf(
            'k' to text(fields["prompt_cache_key"]).orEmpty().toByteArray(),
            't' to flat(present("tools"), CacheHints.FIELD_BYTES),
            's' to flat(system, CacheHints.FIELD_BYTES),
            'u' to flat(user, CacheHints.FIELD_BYTES),
            'c' to flat(user, Int.MAX_VALUE),
        ).filter { it.second.isNotEmpty() }
        return (listOf("v=1", "p=" + token('p', ByteArray(0), secret)) + members.map { (name, input) -> "$name=" + token(name, input, secret) } + "n=${body.toByteArray().size}")
            .joinToString("; ")
    }

    @Test
    fun theHintsOfARandomBodyAreWhatAParsedTreeOfItGives() {
        val random = Random(20261216)
        val characters = listOf("a", "b", "Z", "0", " ", "\u00e9", "\u4e2d", "\ud83d\ude00", "\uffff", "\\\"", "\\\\", "\\/", "\\n", "\\u0041", "\\u00e9", "\\ud83d\\ude00")
        val numbers = listOf("0", "-0", "1.5", "1.50e0", "12345678901234567890", "-1E+400", "3e-7")
        fun space() = listOf("", "", " ", "\n", "\t ").random(random)
        fun string(longest: Int = 12): String = (0 until random.nextInt(0, longest)).joinToString("", "\"", "\"") { characters.random(random) }
        fun long(): String = "\"" + "xy\u00e9 ".repeat(listOf(30, 300, 1_100, 1_400).random(random)) + "\""
        fun value(depth: Int): String = when (if (depth > 4) random.nextInt(0, 5) else random.nextInt(0, 10)) {
            0, 1 -> string()
            2 -> numbers.random(random)
            3 -> listOf("true", "false", "null").random(random)
            4 -> long()
            5, 6, 7 -> (0 until random.nextInt(0, 5)).joinToString(",", "[${space()}", "${space()}]") { space() + value(depth + 1) + space() }
            else -> (0 until random.nextInt(0, 5)).joinToString(",", "{${space()}", "${space()}}") {
                listOf("\"a\"", "\"b\"", "\"type\"", "\"\\u0061\"", "\"\"", string(3)).random(random) + space() + ":" + space() + value(depth + 1)
            }
        }
        val roles = listOf("\"system\"", "\"developer\"", "\"user\"", "\"assistant\"", "7", "null", "\"\\u0075ser\"")
        fun message(): String {
            if (random.nextInt(0, 12) == 0) {
                return value(2)
            }
            val members = ArrayList<String>()
            repeat(random.nextInt(0, 3)) { members += "\"role\":${space()}${roles.random(random)}" }
            repeat(random.nextInt(0, 3)) { members += "\"content\"${space()}:${listOf<() -> String>({ string() }, { long() }, { value(1) }, { "null" }).random(random)()}" }
            return members.shuffled(random).joinToString(",", "{", "}")
        }
        fun messages(): String = when (random.nextInt(0, 12)) {
            0 -> listOf("null", "\"text\"", "{}", "7").random(random)
            else -> (0 until random.nextInt(0, 6)).joinToString(",", "[", "]") { space() + message() }
        }
        val paths = listOf(CHAT, COMPLETIONS, RESPONSES, "/mount$RESPONSES")
        val seen = HashMap<Char, Int>()
        repeat(4_000) {
            val path = paths.random(random)
            val members = arrayListOf("\"model\":\"m\"")
            if (random.nextInt(0, 3) == 0) members += "\"prompt_cache_key\":" + listOf(string(), "\"\"", "null", "7", "\"tenant\"").random(random)
            if (random.nextBoolean()) members += "\"tools\":" + listOf<() -> String>({ value(0) }, { "null" }, { "[]" }).random(random)()
            if (random.nextInt(0, 4) != 0) members += "\"messages\":" + messages()
            if (random.nextBoolean()) members += "\"input\":" + listOf<() -> String>({ messages() }, { long() }, { string() }).random(random)()
            if (random.nextBoolean()) members += "\"instructions\":" + listOf<() -> String>({ string() }, { long() }, { "null" }, { value(1) }).random(random)()
            if (random.nextBoolean()) members += "\"prompt\":" + listOf<() -> String>({ string() }, { long() }, { value(0) }).random(random)()
            if (random.nextInt(0, 10) == 0) members += "\"messages\":" + messages()
            val body = members.shuffled(random).joinToString(",", "{${space()}", "${space()}}")

            val expected = fromTree(body, path, SECRET)
            assertEquals(expected, headerOf(body, path), "$path $body")
            for (name in "ktsuc") {
                if ("; $name=" in expected) {
                    seen.merge(name, 1, Int::plus)
                }
            }
        }
        assertTrue(seen.values.all { it > 100 } && seen.size == 5, "the bodies have each token often: $seen")
    }

    private companion object {
        const val SECRET = "test-secret"
        const val CHAT = "/v1/chat/completions"
        const val COMPLETIONS = "/v1/completions"
        const val RESPONSES = "/v1/responses"

        /** What a body carries for [SECRET]. */
        val SENT_SECRET = sentCacheSecret(SECRET)
        val SENT_SALT = sentCacheSalt(SECRET)

        // The members of the shared vectors under [SECRET]: the partition,
        // the key `spec`, the tools of the first vector, the system message
        // `sys`, and the first user message `hello`, its start and the
        // whole of it.
        const val P = "p=2887dac03c29918ecc3f73d87cbdcb32"
        const val K = "k=51bdb59471bd66de059ebb31078d37a3"
        const val T = "t=6d8e0eab54c5877e6fddf427d0ad6bc0"
        const val S = "s=f182391294f72c108830a4841b5eecc1"
        const val U = "u=547ca5cd239b55d21b629ae556826be4"
        const val C = "c=36a2a06026fdd9f98935dbc585c5c944"

        /** Strings in the order of their UTF-8 bytes. */
        val UTF8_ORDER = Comparator<String> { a, b ->
            val x = a.toByteArray()
            val y = b.toByteArray()
            val differs = (0 until minOf(x.size, y.size)).firstOrNull { x[it] != y[it] }
            if (differs == null) x.size - y.size else (x[differs].toInt() and 0xff) - (y[differs].toInt() and 0xff)
        }
    }
}
