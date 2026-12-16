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
import sh.tinfoil.internal.transport.Span
import java.io.ByteArrayOutputStream
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What a request's cache prefix covers, and which requests have one. */
class CachePrefixTest {
    private fun prepare(
        body: String,
        path: String = CHAT,
        authorization: String = "Bearer $API_KEY",
    ): PreparedRequest = runBlocking {
        val request = Request.Builder().url("https://gateway.example$path").header("Authorization", authorization)
            .post(body.toByteArray().toRequestBody("application/json".toMediaType())).build()
        GatewayRequest.prepare(request, SECRET)
    }

    private fun PreparedRequest.salt(): String {
        val sent = Buffer().also { request.body!!.writeTo(it) }.readUtf8()
        return (Json.parseToJsonElement(sent).jsonObject.getValue(GatewayRequest.CACHE_SALT_FIELD) as JsonPrimitive).content
    }

    /** The prefix that a request with [body] to [path] carries, or null. */
    private fun prefixOf(body: String, path: String = CHAT): String? =
        prepare(body, path).request.header(GatewayRequest.CACHE_PREFIX_HEADER)

    /** The bytes that the prefix of a request with [body] to [path] is the keyed hash of, or null. */
    private fun inputOf(body: String, path: String = CHAT): ByteArray? {
        val text = body.toByteArray()
        val members = HashMap<String, Span>()
        assertTrue(
            JsonObjectText.members(text) { nameStart, nameEnd, valueStart, valueEnd ->
                members[JsonObjectText.string(text, nameStart, nameEnd)!!] = Span(valueStart, valueEnd)
            } >= 0,
            body,
        )
        return CachePrefix.input(
            text, path, members["prompt_cache_key"], members["tools"], members["messages"],
            members["instructions"], members["input"], members["prompt"],
        )
    }

    /** [content] behind its length in four bytes, the most significant first. */
    private fun lp(content: ByteArray): ByteArray = byteArrayOf(
        (content.size ushr 24).toByte(), (content.size ushr 16).toByte(), (content.size ushr 8).toByte(), content.size.toByte(),
    ) + content

    private fun lp(content: String): ByteArray = lp(content.toByteArray())

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)

    /** The prefix of [input], worked out here: its HMAC under the key that HKDF derives from the secret and the API key. */
    private fun keyedHash(input: ByteArray): String {
        val pseudorandomKey = hmac(API_KEY.toByteArray(), SECRET.toByteArray())
        val key = hmac(pseudorandomKey, "tinfoil/client-cache-route/v3".toByteArray() + 1.toByte())
        return hmac(key, input).joinToString("") { "%02x".format(it) }
    }

    private fun chat(tools: String, system: String, user: String, rest: String = ""): String =
        """{"model":"test-model","tools":$tools,"messages":[{"role":"system","content":"$system"},""" +
            """{"role":"user","content":"$user"}$rest]}"""

    @Test
    fun thePrefixIsTheKeyedHashOfTheKeyAndTheThreeFlattenedFields() {
        val spec = """{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}]}"""
        val input = lp("spec") + lp("") + lp("") + lp(lp("hello"))
        assertEquals(29, input.size)
        assertContentEquals(input, inputOf(spec))
        assertEquals("bb740d0959bbedefd64313c549e35475238b35a15920b0e05745a5e7a1895ec0", prefixOf(spec))
        assertEquals("DpKycpNLBpMrAyjpNCVBx66rSpZVwsZJPz5Ty66bBy8", prepare(spec).salt())

        // An object's members go by name, and each name and scalar behind its length.
        val tools = """{"prompt_cache_key":"k","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"}]}"""
        val flatTools = lp("n") + lp("1.5") + lp("name") + lp("f") + lp("strict") + lp("true")
        assertEquals(43, flatTools.size)
        assertContentEquals(lp("k") + lp(flatTools) + lp(lp("sys")) + lp(""), inputOf(tools))
        assertEquals("bc7b5088506e89eb60fd11ede50d83b9a0a33d3526add3343464e402f5eaf9f7", prefixOf(tools))

        for (body in listOf(spec, tools)) {
            assertEquals(keyedHash(inputOf(body)!!), prefixOf(body), body)
        }
    }

    @Test
    fun aNumberIsFlattenedAsTheBodyWritesIt() {
        val body = """{"prompt_cache_key":"k","tools":[{"n":1.50e0,"big":12345678901234567890,"neg":-0}]}"""
        assertContentEquals(
            lp("k") + lp(lp("big") + lp("12345678901234567890") + lp("n") + lp("1.50e0") + lp("neg") + lp("-0")) + lp("") + lp(""),
            inputOf(body),
        )
        assertNotEquals(prefixOf(body), prefixOf(body.replace("1.50e0", "1.5")))
    }

    @Test
    fun eachEndpointHasItsOwnSystemAndUserFields() {
        // The instructions are the system field, and the first user item of the input the user field.
        val responses = """{"model":"m","prompt_cache_key":"r","instructions":"be brief","input":[{"role":"assistant","content":"no"},""" +
            """{"role":"user","content":[{"type":"input_text","text":"hi"}]},{"role":"user","content":"later"}]}"""
        val content = lp("text") + lp("hi") + lp("type") + lp("input_text")
        assertContentEquals(lp("r") + lp("") + lp(lp("be brief")) + lp(content), inputOf(responses, RESPONSES))
        assertContentEquals(inputOf(responses, RESPONSES), inputOf(responses, "/mount$RESPONSES"))
        // An input that is text is the user field.
        assertContentEquals(
            lp("r") + lp("") + lp("") + lp(lp("hi")),
            inputOf("""{"prompt_cache_key":"r","instructions":null,"input":"hi"}""", RESPONSES),
        )
        // The prompt is the user field of a completion, whatever it is.
        val completions = """{"model":"m","prompt_cache_key":"c","prompt":["a",1.50e0,true,null,{"b":false}],"instructions":"not here"}"""
        assertContentEquals(
            lp("c") + lp("") + lp("") + lp(lp("a") + lp("1.50e0") + lp("true") + lp("b") + lp("false")),
            inputOf(completions, COMPLETIONS),
        )
        // The members of another endpoint's request are not part of a chat's.
        val chat = """{"prompt_cache_key":"k","prompt":"p","input":"i","instructions":"s","messages":[{"role":"user","content":"u"}]}"""
        assertContentEquals(lp("k") + lp("") + lp("") + lp(lp("u")), inputOf(chat))
        // A list of messages that is not one has no system or user message.
        for (messages in listOf("\"text\"", """{"role":"user","content":"u"}""", "7", "null")) {
            assertContentEquals(lp("k") + lp("") + lp("") + lp(""), inputOf("""{"prompt_cache_key":"k","messages":$messages}"""), messages)
        }
    }

    @Test
    fun theSystemAndUserMessagesAreTheFirstOfTheirRoles() {
        val messages = """[7,"text",{"role":7,"content":"number"},{"content":"no role"},{"role":"tool","content":"t"},""" +
            """{"role":"developer","content":"first system"},{"role":"system","content":"second system"},""" +
            """{"role":"user","content":"first user"},{"role":"user","content":"second user"}]"""
        assertContentEquals(
            lp("k") + lp("") + lp(lp("first system")) + lp(lp("first user")),
            inputOf("""{"prompt_cache_key":"k","messages":$messages}"""),
        )
        // The first message of a role is the one, even without a content.
        assertContentEquals(
            lp("k") + lp("") + lp("") + lp(""),
            inputOf("""{"prompt_cache_key":"k","messages":[{"role":"user"},{"role":"system","content":null},{"role":"user","content":"u"},{"role":"system","content":"s"}]}"""),
        )
        // A name counts as it is once decoded, and the last of a repeated member is the one that counts.
        assertContentEquals(
            lp("k") + lp("") + lp("") + lp(lp("last")),
            inputOf("""{"prompt_cache_key":"k","messages":[{"role":"system","r\u006fle":"user","content":"first","c\u006fntent":"last"}]}"""),
        )
    }

    @Test
    fun aPromptUnderTheFloorHasNoPrefixUnlessTheRequestHasAKey() {
        // Each body's prompt measures [counted] bytes more than its filler.
        class Case(val path: String, val counted: Int, val body: (filler: String) -> String)
        val cases = listOf(
            Case(CHAT, "sys".length) { """{"model":"test-model","messages":[{"role":"system","content":"sys"},{"role":"user","content":"$it"}]}""" },
            // The strings of the tools and of content parts count, and no name or number.
            Case(CHAT, "function".length + "f".length + "text".length) {
                """{"model":"test-model","tools":[{"type":"function","function":{"name":"f","n":12345}}],""" +
                    """"messages":[{"role":"user","content":[{"type":"text","text":"$it"}]}]}"""
            },
            // The content of every message counts, whatever its role.
            Case(CHAT, "one".length + "two".length) {
                """{"model":"test-model","messages":[{"role":"user","content":"one"},{"role":"assistant","content":"$it"},{"role":"tool","content":"two"}]}"""
            },
            Case(COMPLETIONS, "end".length) { """{"model":"test-model","prompt":["$it","end"]}""" },
            Case(RESPONSES, "ins".length) { """{"model":"test-model","instructions":"ins","input":[{"role":"user","content":"$it"}]}""" },
            Case("/mount$RESPONSES", 0) { """{"model":"test-model","input":"$it"}""" },
        )
        for (case in cases) {
            val under = case.body("x".repeat(CachePrefix.MIN_PROMPT_BYTES - case.counted - 1))
            val at = case.body("x".repeat(CachePrefix.MIN_PROMPT_BYTES - case.counted))
            assertNull(prefixOf(under, case.path), "a prompt under the floor carries no prefix: ${case.path}")
            assertNotNull(prefixOf(at, case.path), "a prompt at the floor carries one: ${case.path}")
            assertNotNull(prefixOf("""{"prompt_cache_key":"key",""" + under.substring(1), case.path), "and so does a request with a key")
            assertNull(prefixOf("""{"prompt_cache_key":"",""" + under.substring(1), case.path), "unless the key is empty")
            assertNull(prefixOf("""{"prompt_cache_key":7,""" + under.substring(1), case.path), "or is not a string")
            // The floor leaves the cache salt.
            assertEquals("DpKycpNLBpMrAyjpNCVBx66rSpZVwsZJPz5Ty66bBy8", prepare(under, case.path).salt())
        }
    }

    @Test
    fun theSizeOfAPromptIsThatOfItsStringsInUtf8AsTheirEscapesSpellThem() {
        val long = "x".repeat(CachePrefix.MIN_PROMPT_BYTES)
        fun user(content: String) = """{"model":"m","messages":[{"role":"user","content":$content}]}"""
        // Two bytes for each of these characters, however they are written.
        assertNotNull(prefixOf(user("\"" + "\u00e9".repeat(CachePrefix.MIN_PROMPT_BYTES / 2) + "\"")))
        assertNotNull(prefixOf(user("\"" + "\\u00e9".repeat(CachePrefix.MIN_PROMPT_BYTES / 2) + "\"")))
        assertNull(prefixOf(user("\"" + "\\u00e9".repeat(CachePrefix.MIN_PROMPT_BYTES / 2 - 1) + "x\"")))
        // An escape is one character, and a pair of surrogates four bytes.
        assertNull(prefixOf(user("\"" + "\\n".repeat(CachePrefix.MIN_PROMPT_BYTES - 1) + "\"")))
        assertNotNull(prefixOf(user("\"" + "\\ud83d\\ude00".repeat(CachePrefix.MIN_PROMPT_BYTES / 4) + "\"")))
        // Members of another endpoint's request, and what is not a message's content, count nothing.
        assertNull(prefixOf("""{"model":"m","prompt":"$long","input":"$long","messages":[{"role":"user","content":"hello","name":"$long"}]}"""))
        // Of a repeated member, the last is the one that counts.
        assertNull(prefixOf("""{"model":"m","messages":[{"role":"user","content":"$long","content":"short"}]}"""))
        assertNull(prefixOf("""{"model":"m","messages":[{"role":"user","content":{"a":"$long","a":"short"}}]}"""))
        // A long prompt without tools, a system message or a user message has nothing to cover.
        assertNull(prefixOf("""{"model":"m","messages":[{"role":"assistant","content":"$long"}]}"""))
    }

    @Test
    fun whatIsNotCoveredChangesNothing() {
        val long = "x".repeat(CachePrefix.MIN_PROMPT_BYTES)
        val tool = """[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]"""
        val base = assertNotNull(prefixOf(chat(tool, "be brief", "first question $long")))
        val same = mapOf(
            "later turns of the conversation" to chat(
                tool, "be brief", "first question $long",
                """,{"role":"assistant","content":"an answer"},{"role":"user","content":"a second question"}""",
            ),
            "the order of an object's members" to
                chat("""[{"function":{"parameters":{"type":"object"},"name":"lookup"},"type":"function"}]""", "be brief", "first question $long"),
            "the other role for the system message" to
                chat(tool, "be brief", "first question $long").replace("\"role\":\"system\"", "\"role\":\"developer\""),
            "a sampling parameter" to
                chat(tool, "be brief", "first question $long").replace("\"model\":\"test-model\"", "\"model\":\"test-model\",\"temperature\":0.5"),
            "another model" to chat(tool, "be brief", "first question $long").replace("test-model", "another-model"),
            "the space between values" to chat(tool.replace(":", " : ").replace(",", " ,\n"), "be brief", "first question $long"),
        )
        for ((what, body) in same) {
            assertEquals(base, prefixOf(body), what)
        }
    }

    @Test
    fun whatIsCoveredChangesThePrefix() {
        val long = "x".repeat(CachePrefix.MIN_PROMPT_BYTES)
        val tool = """[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]"""
        val body = chat(tool, "be brief", "first question $long")
        val base = assertNotNull(prefixOf(body))
        val keyed = """{"prompt_cache_key":"tenant-a",""" + body.substring(1)
        val others = mapOf(
            "another first user message" to chat(tool, "be brief", "another question $long"),
            "another system message" to chat(tool, "be thorough", "first question $long"),
            "other tools" to chat("""[{"type":"function","function":{"name":"search"}}]""", "be brief", "first question $long"),
            "a prompt_cache_key" to keyed,
            "another prompt_cache_key" to keyed.replace("tenant-a", "tenant-b"),
        )
        val prefixes = others.mapValues { (what, other) -> assertNotNull(prefixOf(other), what) }
        assertEquals(others.size + 1, (prefixes.values + base).toSet().size, "$prefixes")

        // Another secret in the body, or another API key, is another prefix and another salt.
        val own = prepare("""{"user_cache_secret":"end-user",""" + body.substring(1))
        val otherKey = prepare(body, authorization = "Bearer other-api-key")
        for (other in listOf(own, otherKey)) {
            assertNotEquals(base, assertNotNull(other.request.header(GatewayRequest.CACHE_PREFIX_HEADER)))
            assertNotEquals(prepare(body).salt(), other.salt())
        }
    }

    @Test
    fun theThreeFieldsShareOneWindow() {
        val long = "x".repeat(CachePrefix.MIN_PROMPT_BYTES)
        val fills = "s".repeat(CachePrefix.WINDOW_BYTES)
        // A system message that fills the window leaves the first user
        // message out, so the conversations of one application share a prefix.
        assertEquals(prefixOf(chat("null", fills, "one question $long")), prefixOf(chat("null", fills, "another question $long")))
        val half = fills.substring(CachePrefix.WINDOW_BYTES / 2)
        assertNotEquals(prefixOf(chat("null", half, "one question $long")), prefixOf(chat("null", half, "another question $long")))
        // What lies past the window changes nothing.
        assertEquals(
            prefixOf(chat("null", "be brief", "same start $long one end")),
            prefixOf(chat("null", "be brief", "same start $long another end")),
        )
        assertContentEquals(
            lp("") + lp("") + lp(lp("s".repeat(CachePrefix.WINDOW_BYTES - 4))) + lp(""),
            inputOf(chat("null", fills, "one question $long")),
        )
    }

    @Test
    fun aFrameIsCutToTheRoomThatIsLeftAndNotWrittenWithoutRoom() {
        fun body(tools: String, system: String, user: String) =
            """{"prompt_cache_key":"k","tools":"$tools","messages":[{"role":"system","content":"$system"},{"role":"user","content":"$user"}]}"""
        // The cut is of bytes: after 5 bytes of tools and 4 of its own
        // length, a text of two-byte characters is cut inside one.
        val accents = "\u00e9".repeat(600)
        val cut = accents.toByteArray().copyOf(CachePrefix.WINDOW_BYTES - 5 - 4)
        assertEquals(0xc3.toByte(), cut.last())
        assertContentEquals(lp("k") + lp(lp("t")) + lp(lp(cut)) + lp(""), inputOf(body("t", accents, "user")))
        // The same text, written with escapes, is cut at the same byte.
        assertContentEquals(inputOf(body("t", accents, "user")), inputOf(body("t", "\\u00e9".repeat(600), "user")))

        // A frame takes its length and at least a byte of room for the rest.
        val window = CachePrefix.WINDOW_BYTES
        assertContentEquals(
            lp("k") + lp(lp("t".repeat(window - 9))) + lp(lp("s")) + lp(""),
            inputOf(body("t".repeat(window - 9), "system", "user")),
            "five bytes are left: a length and one byte",
        )
        for (left in 0..4) {
            assertContentEquals(
                lp("k") + lp(lp("t".repeat(window - 4 - left))) + lp("") + lp(""),
                inputOf(body("t".repeat(window - 4 - left), "", "user")),
                "$left bytes are left: not even an empty text is written",
            )
        }
        assertContentEquals(
            lp("k") + lp(lp("t".repeat(window - 4))) + lp("") + lp(""),
            inputOf(body("t".repeat(window * 3), "system", "user")),
        )
    }

    @Test
    fun anObjectsMembersAreFlattenedInTheByteOrderOfTheirNamesAndTheLastOfARepeatedNameCounts() {
        // In UTF-8, U+FFFF sorts before a character beyond it; in UTF-16 it would not.
        val body = "{\"prompt_cache_key\":\"k\",\"tools\":{\"\ud83d\ude00\":1,\"\uffff\":2,\"z\":3,\"\u00e9\":4,\"\":5,\"Z\":6,\"za\":7}}"
        assertContentEquals(
            lp("k") + lp(
                lp("") + lp("5") + lp("Z") + lp("6") + lp("z") + lp("3") + lp("za") + lp("7") +
                    lp("\u00e9") + lp("4") + lp("\uffff") + lp("2") + lp("\ud83d\ude00") + lp("1"),
            ) + lp("") + lp(""),
            inputOf(body),
        )
        assertContentEquals(
            lp("k") + lp(lp("a") + lp("last") + lp("b") + lp("2")) + lp("") + lp(""),
            inputOf("""{"prompt_cache_key":"k","tools":{"b":1,"a":"first","b":2,"\u0061":"last"}}"""),
        )
    }

    @Test
    fun whatIsNotAScalarOrAContainerOfOneFlattensToNothing() {
        assertContentEquals(
            lp("k") + lp(lp("a") + lp("b") + lp("false") + lp("c") + lp("d") + lp("x") + lp("e") + lp("")) + lp("") + lp(""),
            inputOf("""{"prompt_cache_key":"k","tools":[null,[],{},[[null,[]]],{"a":null,"b":false,"c":{},"d":["x"],"e":""}]}"""),
        )
        // Tools that are null are missing, and so is a body without them.
        assertContentEquals(inputOf("""{"prompt_cache_key":"k"}"""), inputOf("""{"prompt_cache_key":"k","tools":null}"""))
    }

    @Test
    fun aStringIsFlattenedAsItsEscapesSpellIt() {
        val written = """"a\"b\\c\/d\b\f\n\r\t\u0041\u00e9\u4e2d\ud83d\ude00\ud800x\udc00\ud83d\u0041\ud83d\ud83d\ude00""""
        val spelled = "a\"b\\c/d\b\u000c\n\r\tA\u00e9\u4e2d\ud83d\ude00\ufffdx\ufffd\ufffdA\ufffd\ud83d\ude00"
        assertContentEquals(
            lp("k") + lp(lp(spelled)) + lp("") + lp(""),
            inputOf("""{"prompt_cache_key":"k","tools":$written}"""),
        )
        // The key is read the same way, and is not cut.
        val key = "k\u00e9".repeat(CachePrefix.WINDOW_BYTES)
        assertContentEquals(
            lp(key) + lp("") + lp("") + lp(""),
            inputOf("""{"prompt_cache_key":"${"k\\u00e9".repeat(CachePrefix.WINDOW_BYTES)}"}"""),
        )
    }

    @Test
    fun deepNestingIsFollowedWithoutTheThreadsStack() {
        val depth = JsonObjectText.MAX_DEPTH - 2
        val arrays = "[".repeat(depth) + "\"deep\"" + "]".repeat(depth)
        assertContentEquals(lp("k") + lp(lp("deep")) + lp("") + lp(""), inputOf("""{"prompt_cache_key":"k","tools":$arrays}"""))
        assertNull(prefixOf("""{"model":"m","tools":$arrays}"""), "its size is measured too")

        // What is nested deep in objects is measured too.
        fun deep(text: String) = "{\"a\":".repeat(depth) + "\"$text\"" + "}".repeat(depth)
        assertNull(prefixOf("""{"model":"m","tools":${deep("x".repeat(CachePrefix.MIN_PROMPT_BYTES - 1))}}"""))
        assertNotNull(prefixOf("""{"model":"m","tools":${deep("x".repeat(CachePrefix.MIN_PROMPT_BYTES))}}"""))

        // Each level of an object writes its name, so the window ends the descent.
        val objects = "{\"a\":".repeat(depth) + "1" + "}".repeat(depth)
        val levels = (CachePrefix.WINDOW_BYTES - 4) / 5
        val flat = ByteArrayOutputStream().also { out -> repeat(levels) { out.write(lp("a")) } }.toByteArray()
        assertContentEquals(lp("k") + lp(flat) + lp("") + lp(""), inputOf("""{"prompt_cache_key":"k","tools":$objects}"""))
    }

    @Test
    fun anObjectWithMoreMembersThanTheWindowTakesIsFlattenedAsFarAsTheWindowGoes() {
        val names = (0 until 2_000).map { "n%04d".format(it) }
        // The members are in no order, and some are repeated, early and late.
        val members = (names.shuffled(Random(20261213)).map { "\"$it\":\"\"" } + "\"n0003\":\"again\"" + "\"n1999\":7")
            .joinToString(",", "\"n0001\":\"first\",", "")
        val body = """{"prompt_cache_key":"k","tools":{$members}}"""

        val input = assertNotNull(inputOf(body))

        assertContentEquals(fromTree(body, CHAT), input)
        // The key, the length of the flattened tools, and then the tools:
        // the members with the least names, and of a repeated one the last.
        val start = lp("n0000") + lp("") + lp("n0001") + lp("") + lp("n0002") + lp("") + lp("n0003") + lp("again") + lp("n0004")
        val tools = lp("k").size + 4
        assertContentEquals(start, input.copyOfRange(tools, tools + start.size))
    }

    /** The input of [body], from a parsed tree of it, by the rules as they are written down. */
    private fun fromTree(body: String, path: String): ByteArray? {
        val fields = Json.parseToJsonElement(body).jsonObject
        fun present(name: String): JsonElement? = fields[name]?.takeUnless { it is JsonNull }
        fun text(element: JsonElement?): String? = (element as? JsonPrimitive)?.takeIf { it.isString }?.content
        fun size(element: JsonElement?): Int = when (element) {
            is JsonPrimitive -> if (element.isString) element.content.toByteArray().size else 0
            is JsonArray -> element.sumOf { size(it) }
            is JsonObject -> element.values.sumOf { size(it) }
            null -> 0
        }
        fun contentSize(element: JsonElement?): Int =
            if (element is JsonArray) element.sumOf { size((it as? JsonObject)?.get("content")) } else size(element)
        fun firstContent(messages: JsonArray, vararg roles: String): JsonElement? =
            messages.firstOrNull { it is JsonObject && text(it["role"]) in roles }?.let { (it as JsonObject)["content"] }
                ?.takeUnless { it is JsonNull }
        val window = ByteArrayOutputStream()
        fun frame(content: ByteArray) {
            val room = CachePrefix.WINDOW_BYTES - window.size() - 4
            if (room > 0) {
                window.write(lp(content.copyOf(minOf(content.size, room))))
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

        val key = text(fields["prompt_cache_key"]).orEmpty()
        val tools = present("tools")
        var system: JsonElement? = null
        var user: JsonElement? = null
        var promptSize = size(tools)
        when {
            path.endsWith("/chat/completions") -> {
                val messages = present("messages")
                if (messages is JsonArray) {
                    system = firstContent(messages, "system", "developer")
                    user = firstContent(messages, "user")
                }
                promptSize += contentSize(messages)
            }
            path.endsWith("/completions") -> {
                user = present("prompt")
                promptSize += size(user)
            }
            path.endsWith("/responses") -> {
                system = present("instructions")
                val input = present("input")
                user = if (input is JsonArray) firstContent(input, "user") else input?.takeIf { text(it) != null }
                promptSize += size(system) + contentSize(input)
            }
        }
        if (key.isEmpty() && (promptSize < CachePrefix.MIN_PROMPT_BYTES || (tools == null && system == null && user == null))) {
            return null
        }
        val input = ByteArrayOutputStream()
        input.write(lp(key))
        for (field in listOf(tools, system, user)) {
            val from = window.size()
            flatten(field)
            input.write(lp(window.toByteArray().copyOfRange(from, window.size())))
        }
        return input.toByteArray()
    }

    @Test
    fun theInputOfARandomBodyIsWhatAParsedTreeOfItGives() {
        val random = Random(20261213)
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
        var keyed = 0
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

            val expected = fromTree(body, path)
            assertContentEquals(expected, inputOf(body, path), "$path $body")
            if (expected != null) {
                keyed++
            }
        }
        assertTrue(keyed in 1_000..3_500, "$keyed of the bodies have a prefix")
    }

    private companion object {
        const val SECRET = "test-secret"
        const val API_KEY = "test-api-key"
        const val CHAT = "/v1/chat/completions"
        const val COMPLETIONS = "/v1/completions"
        const val RESPONSES = "/v1/responses"

        /** Strings in the order of their UTF-8 bytes. */
        val UTF8_ORDER = Comparator<String> { a, b ->
            val x = a.toByteArray()
            val y = b.toByteArray()
            val differs = (0 until minOf(x.size, y.size)).firstOrNull { x[it] != y[it] }
            if (differs == null) x.size - y.size else (x[differs].toInt() and 0xff) - (y[differs].toInt() and 0xff)
        }
    }
}
