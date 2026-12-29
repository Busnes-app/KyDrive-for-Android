package org.kysecurity.drive

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.drive.core.ServerTrust
import java.io.File

/** Rules from AGENTS.md that a reviewer would otherwise have to remember. Runs from app/. */
class SourceRulesTest {
    private val sources = listOf("main", "krotri").flatMap { File("src/$it/java").walkTopDown().filter { f -> f.extension == "kt" } }
    private val manifest = File("src/main/AndroidManifest.xml").readText()

    @Test
    fun sourcesAreFound() {
        assertTrue("no sources under ${File("src/main/java").absolutePath}", sources.size > 3)
    }

    @Test
    fun nothingLogs() {
        // Logs reach logcat and bug reports; file names, tokens and URLs must never go there.
        val offenders = sources.filter { Regex("""\bandroid\.util\.Log\b|\bLog\.[vdiwe]\(|\bprintln\(""").containsMatchIn(it.readText()) }
        assertEquals(emptyList<File>(), offenders)
    }

    @Test
    fun everyActivityIsSecure() {
        val declared = Regex("""<activity\s[^>]*android:name="\.(\w+)"""").findAll(manifest).map { it.groupValues[1] }.toList()
        assertTrue(declared.isNotEmpty())
        for (name in declared) {
            val text = sources.single { it.nameWithoutExtension == name }.readText()
            // zxing's scanner has its own base class, so it secures its window itself.
            val secure = Regex("""class $name\s*:\s*SecureActivity\(\)""").containsMatchIn(text) ||
                (name == "SecureCaptureActivity" && Regex("""secureWindow\(window\)\s*super\.onCreate""").containsMatchIn(text))
            assertTrue("$name must extend SecureActivity", secure)
        }
        // What the brands add: only the link that ends a sign-in, which shows nothing and secures its window.
        val added = listOf("krotri", "ky", "play", "github", "fdroid").map { File("src/$it/AndroidManifest.xml") }.filter { it.exists() }
            .flatMap { f -> Regex("""<activity\s[^>]*android:name="([^"]+)"""").findAll(f.readText()).map { it.groupValues[1] } }
        assertEquals(listOf(".SignInCallbackActivity"), added)
        val callback = sources.single { it.name == "SignInCallbackActivity.kt" }.readText()
        assertTrue("secureWindow(window)" in callback && "setContentView" !in callback)
        // Only SecureActivity itself may extend the AppCompat base directly.
        val direct = sources.filter { Regex(""":\s*AppCompatActivity\(\)""").containsMatchIn(it.readText()) }.map { it.name }
        assertEquals(listOf("SecureActivity.kt"), direct)
    }

    @Test
    fun textFieldsKeepTheKeyboardFromLearning() {
        // privateText sets IME_FLAG_NO_PERSONALIZED_LEARNING; every field must come from it.
        val layouts = File("src/main/res").walkTopDown().filter { it.extension == "xml" }
        assertEquals(emptyList<File>(), layouts.filter { Regex("""<(\w+\.)*\w*EditText\b""").containsMatchIn(it.readText()) }.toList())
        val makers = sources.filter { Regex("""\b\w*EditText\(""").containsMatchIn(it.readText()) }.map { it.name }
        assertEquals(listOf("Work.kt"), makers)
    }

    /** Only krotriGithub has a build for the staging servers. */
    private val staging = BuildConfig.BUILD_TYPE == "staging"

    @Test
    fun productNameComesFromTheBrandConfig() {
        // Gradle generates brand_name, app_name and operator_line per brand from brand-build*.json.
        assertEquals("org.kysecurity.drive" + if (staging) ".github.staging" else "", BuildConfig.APPLICATION_ID)
        assertEquals(BuildConfig.FLAVOR_brand, BuildConfig.BRAND_PROFILE)
        assertTrue(
            "unexpected flavor combination: ${BuildConfig.FLAVOR}",
            BuildConfig.FLAVOR in setOf("krotriPlay", "krotriGithub", "krotriFdroid", "kyFdroid"),
        )
        val isKrotri = BuildConfig.FLAVOR_brand == "krotri"
        val profileFile = if (isKrotri) "brand-build-krotri.json" else "brand-build.json"
        val brandJson = JSONObject(File(profileFile).readText())
        val native = brandJson.getJSONObject("products").getJSONObject("kydrive").getJSONObject("native")
        val operatorLine = brandJson.getJSONObject("strings").getString("operatorLine")

        assertEquals(if (isKrotri) "krotri" else "ky", BuildConfig.BRAND_PROFILE)
        assertEquals(native.getString("name"), BuildConfig.BRAND_NAME)
        assertEquals(operatorLine, BuildConfig.OPERATOR_LINE)
        assertEquals(if (isKrotri) "heather-pair" else "busnes-pair", BuildConfig.DEFAULT_THEME_PAIR)

        val kyProductNames = Regex("""\b(KyDrive|KyPost|KyAuth|KyIdentity|KyCalendar|KyNotes|KyMessages|KyVault|KyVerify)\b""")
        val krotri = Regex("""\bKrotri\b""", RegexOption.IGNORE_CASE)
        val zentri = Regex("""\bZentri\b|zentri\.me""", RegexOption.IGNORE_CASE)
        val launcherLabel = native.getString("launcherLabel")
        val displayValues = listOf(BuildConfig.BRAND_NAME, launcherLabel, BuildConfig.OPERATOR_LINE)

        for (value in displayValues) {
            assertTrue("leftover Zentri in '$value'", !zentri.containsMatchIn(value))
        }
        if (isKrotri) {
            assertTrue(BuildConfig.FLAVOR_channel in setOf("play", "github", "fdroid"))
            assertEquals(listOf("Krotri Drive", "Drive"), listOf(BuildConfig.BRAND_NAME, launcherLabel))
            assertEquals("Krotri, built on Ky\u00a0Technologies.", BuildConfig.OPERATOR_LINE)
            assertTrue("operatorLine must not claim a trade name", !BuildConfig.OPERATOR_LINE.contains("trade name", ignoreCase = true))
            for (value in displayValues) {
                assertTrue("Krotri flavor (${BuildConfig.FLAVOR}) must not show Ky product name in '$value'", !kyProductNames.containsMatchIn(value))
            }
        } else {
            assertEquals("fdroid", BuildConfig.FLAVOR_channel)
            assertEquals(listOf("KyDrive", "KyDrive"), listOf(BuildConfig.BRAND_NAME, launcherLabel))
            assertEquals("Built on Ky\u00a0Technologies.", BuildConfig.OPERATOR_LINE)
            for (value in displayValues) {
                assertTrue("Ky flavor (${BuildConfig.FLAVOR}) must not show Krotri in '$value'", !krotri.containsMatchIn(value))
            }
        }

        val strings = Regex("""<string name="(\w+)"[^>]*>([^<]*)<""").findAll(File("src/main/res/values/strings.xml").readText())
            .associate { it.groupValues[1] to it.groupValues[2] }
        assertEquals(emptyMap<String, String>(), strings.filterValues { Regex("""\b(KyDrive|Krotri|Zentri)\b|zentri\.me""", RegexOption.IGNORE_CASE).containsMatchIn(it) })
        assertTrue("brand_name, app_name and operator_line are generated", strings.keys.none { it in setOf("brand_name", "app_name", "operator_line") })
        // A layout shows a string as written, so one with a placeholder must be set in code.
        val formatted = strings.filterValues { it.contains("%1") }.keys
        val layouts = File("src/main/res/layout").walkTopDown().filter { it.extension == "xml" }
        val shown = layouts.flatMap { f -> Regex("""@string/(\w+)""").findAll(f.readText()).map { "${f.name}: ${it.groupValues[1]}" } }
        assertEquals(emptyList<String>(), shown.filter { it.substringAfter(": ") in formatted }.toList())
    }

    @Test
    fun eulaAndHostedConfigOnlyInKrotriBuilds() {
        val urls = listOf(
            BuildConfig.HOSTED_SERVER,
            BuildConfig.IDENTITY_ORIGIN,
            BuildConfig.REVIEW_PAIR_URL,
            BuildConfig.REVIEW_APP_ORIGIN,
            BuildConfig.EULA_URL,
            BuildConfig.PRIVACY_URL,
        )
        if (BuildConfig.BRAND_PROFILE == "krotri") {
            assertEquals(
                listOf(
                    if (staging) "https://drive.staging.krotri.app" else "https://drive.krotri.app",
                    if (staging) "https://id.staging.krotri.app" else "https://id.krotri.app",
                    "https://id.demo.krotri.app/review/pair",
                    "https://drive.demo.krotri.app",
                    "https://krotri.com/eula.html",
                    "https://krotri.com/privacy.html",
                ),
                urls,
            )
            assertEquals("Krotri Account", BuildConfig.ACCOUNT_NAME)
            val trust = ServerTrust(BuildConfig.IDENTITY_ORIGIN, BuildConfig.VAULT_TRUST)
            assertEquals(File(if (staging) "trust/staging.json" else "trust/production.json").readText().let { JSONObject(it).getString("witness_key").isNotEmpty() }, trust.ready)
        } else {
            assertEquals(listOf("", "", "", "", "", "https://busnes.app/privacy.html"), urls)
            assertEquals("KyIdentity", BuildConfig.ACCOUNT_NAME)
            assertEquals("", BuildConfig.VAULT_TRUST)
        }
    }

    @Test
    fun brandPalettesMatchKyUiTokens() {
        val krotriLight = File("src/krotri/res/values/colors.xml").readText()
        val krotriDark = File("src/krotri/res/values-night/colors.xml").readText()
        val kyLight = File("src/main/res/values/colors.xml").readText()
        val kyDark = File("src/main/res/values-night/colors.xml").readText()
        assertTrue("Krotri light uses Heather bg and accent", "#f3f4f7" in krotriLight && "#5b4482" in krotriLight)
        assertTrue("Krotri dark uses Heather bg and accent", "#1e212b" in krotriDark && "#baa6e3" in krotriDark)
        assertTrue("Ky light uses Busnes bg and accent", "#f8f6f0" in kyLight && "#bf3f18" in kyLight)
        assertTrue("Ky dark uses Busnes bg and accent", "#182326" in kyDark && "#f5865f" in kyDark)
    }

    @Test
    fun coreHasNoAndroidImports() {
        // core is the wire layer the iOS app mirrors; it may use java.* and org.json only.
        val core = sources.filter { it.path.contains("/core/") }
        assertTrue(core.isNotEmpty())
        val offenders = core.filter { Regex("""^import (android|androidx|com\.google)\.""", RegexOption.MULTILINE).containsMatchIn(it.readText()) }
        assertEquals(emptyList<File>(), offenders)
    }

    @Test
    fun onlyTheFactoryBuildsAnApi() {
        // Every Api the app builds must carry the certificate floor, which driveApi is what
        // supplies; a second construction site would be a connection without one.
        val makers = sources.filter { Regex("""\bApi\(""").containsMatchIn(it.readText()) }.map { it.name }.sorted()
        assertEquals(listOf("Api.kt", "DeviceTls.kt"), makers)
        // And Api.open is the only place a connection is opened at all.
        assertEquals(listOf("Api.kt"), sources.filter { it.readText().contains("openConnection(") }.map { it.name })
    }

    @Test
    fun noTestCertificateCanShip() {
        // The floor's fixtures are throwaway keys a debuggable APK may trust through
        // debug-overrides. Production source sets stay free of test keys and certs.
        val keys = listOf("src/main", "src/krotri", "src/ky", "src/play", "src/github", "src/fdroid")
            .map(::File)
            .filter { it.exists() }
            .flatMap { dir ->
                dir.walkTopDown().filter { it.extension in setOf("pem", "key", "crt", "p12", "jks") }.toList()
            }
        assertEquals(emptyList<File>(), keys)
    }

    @Test
    fun manifestKeepsDataOnTheDevice() {
        for (attr in listOf(
            """android:allowBackup="false"""",
            """android:fullBackupContent="false"""",
            """android:dataExtractionRules="@xml/data_extraction_rules"""",
            """android:networkSecurityConfig="@xml/network_security_config"""",
            """android:usesCleartextTraffic="false"""",
        )) {
            assertTrue("manifest lacks $attr", manifest.contains(attr))
        }
    }

    @Test
    fun onlySystemCasAreTrusted() {
        val config = File("src/main/res/xml/network_security_config.xml").readText()
            .replace(Regex("<!--.*?-->", RegexOption.DOT_MATCHES_ALL), "")
        assertTrue(config.contains("""cleartextTrafficPermitted="false""""))
        assertEquals(listOf("system"), Regex("""<certificates src="(\w+)"""").findAll(config).map { it.groupValues[1] }.toList())
        assertTrue("no per-domain overrides", !config.contains("<domain-config"))
    }

    @Test
    fun backupAndTransferExcludeEveryDomain() {
        val rules = File("src/main/res/xml/data_extraction_rules.xml").readText()
        val domains = listOf("root", "database", "sharedpref", "file", "external", "device_root", "device_database", "device_sharedpref", "device_file")
        for (section in listOf("cloud-backup", "device-transfer")) {
            val body = Regex("<$section>(.*?)</$section>", RegexOption.DOT_MATCHES_ALL).find(rules)!!.groupValues[1]
            for (d in domains) assertTrue("$section misses $d", body.contains("""<exclude domain="$d" path="." />"""))
            assertTrue("$section must not include anything", !body.contains("<include"))
        }
    }
}
