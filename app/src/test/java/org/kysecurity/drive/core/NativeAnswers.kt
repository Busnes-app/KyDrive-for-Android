package org.kysecurity.drive.core

import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import java.net.InetSocketAddress

/** A local server that gives the answers a real KyDrive server gave, recorded in `signin/answers.json`. */
internal class NativeAnswers : AutoCloseable {
    class Asked(val route: String, val body: String, val headers: Map<String, String>) {
        val json: JSONObject get() = JSONObject(body)
    }

    private val recorded = JSONObject(checkNotNull(javaClass.getResource("/signin/answers.json")).readText())
    private val routes = mutableMapOf<String, MutableList<Pair<Int, String>>>()
    val asked = mutableListOf<Asked>()
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        createContext("/") { ex ->
            val route = "${ex.requestMethod} ${ex.requestURI.path}"
            asked += Asked(route, ex.requestBody.readBytes().decodeToString(), ex.requestHeaders.entries.associate { it.key.lowercase() to it.value.first() })
            val next = if (ex.requestURI.path.startsWith("/api/vault") && ex.requestHeaders.getFirst("KyDrive-Vault-Format") != "2") NO_FORMAT
                else routes[route]?.let { if (it.size > 1) it.removeAt(0) else it.single() } ?: (418 to "no answer for $route")
            val bytes = next.second.toByteArray()
            ex.sendResponseHeaders(next.first, if (bytes.isEmpty()) -1 else bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        start()
    }
    val origin = "http://127.0.0.1:${server.address.port}"

    fun recorded(name: String): Pair<Int, String> = recorded.getJSONObject(name).let { it.getInt("status") to it.getString("body") }
    fun body(name: String) = JSONObject(recorded(name).second)

    /** Answers [route] with the recorded [names], one after the other; the last one stays. */
    fun on(route: String, vararg names: String) = answer(route, *names.map(::recorded).toTypedArray())
    fun answer(route: String, vararg answers: Pair<Int, String>) {
        routes[route] = answers.toMutableList()
    }

    fun routes() = asked.map { it.route }
    override fun close() = server.stop(0)

    companion object {
        /** What every route for encrypted files says to a request that doesn't name the format. */
        private val NO_FORMAT = 400 to """{"error":"The server was updated after this page was opened. Reload the page to open encrypted files."}"""
        const val START = "POST /api/sso/kysignon/native/start"
        const val EXCHANGE = "POST /api/sso/kysignon/native/exchange"
        const val BINDING = "POST /api/sso/kysignon/native/binding"
        const val DEVICE = "GET /api/drive/device"
        const val ACCOUNT = "GET /api/vault/account"
        const val RECOVERY = "GET /api/vault-recovery"
        const val KEY = "GET /api/vault-keys/usr_upmgr"
        const val UNLINK = "DELETE /api/devices/self"
    }
}
