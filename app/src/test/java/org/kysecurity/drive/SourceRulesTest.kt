package org.kysecurity.drive

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.json.JSONObject
import org.junit.Test
import java.io.File

/** Rules from AGENTS.md that a reviewer would otherwise have to remember. Runs from app/. */
class SourceRulesTest {
    private val sources = File("src/main/java").walkTopDown().filter { it.extension == "kt" }.toList()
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

    @Test
    fun productNameComesFromTheBrandConfig() {
        // Gradle generates brand_name and app_name from brand-build.json; strings take brand_name as %1$s.
        val strings = Regex("""<string name="(\w+)"[^>]*>([^<]*)<""").findAll(File("src/main/res/values/strings.xml").readText())
            .associate { it.groupValues[1] to it.groupValues[2] }
        assertEquals(emptyMap<String, String>(), strings.filterValues { Regex("""\b(KyDrive|Zentri)""").containsMatchIn(it) })
        assertTrue("brand_name and app_name are generated", strings.keys.none { it == "brand_name" || it == "app_name" })
        // A layout shows a string as written, so one with a placeholder must be set in code.
        val formatted = strings.filterValues { it.contains("%1") }.keys
        val layouts = File("src/main/res/layout").walkTopDown().filter { it.extension == "xml" }
        val shown = layouts.flatMap { f -> Regex("""@string/(\w+)""").findAll(f.readText()).map { "${f.name}: ${it.groupValues[1]}" } }
        assertEquals(emptyList<String>(), shown.filter { it.substringAfter(": ") in formatted }.toList())
        val native = JSONObject(File("brand-build.json").readText()).getJSONObject("products").getJSONObject("kydrive").getJSONObject("native")
        assertEquals(listOf("Zentri.me Drive", "Drive"), listOf(native.getString("name"), native.getString("launcherLabel")))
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
        // debug-overrides. src/main is what a release build packages, so they stay out of it.
        val keys = File("src/main").walkTopDown().filter { it.extension in setOf("pem", "key", "crt", "p12", "jks") }.toList()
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
