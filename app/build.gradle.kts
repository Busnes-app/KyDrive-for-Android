import com.android.build.api.artifact.SingleArtifact

plugins {
    alias(libs.plugins.android.application)
}

// Product names, operator line, and default theme from ky-ui's generated brand-build files.
// Krotri ships on Play, GitHub, and our own F-Droid repo; Ky ships only in the main F-Droid repo
// (owner decision, 2026-12-10).
// Refresh from ky-ui:
//   `node <ky-ui>/scripts/brand.mjs > app/brand-build.json`
//   `KY_BRAND=krotri node <ky-ui>/scripts/brand.mjs > app/brand-build-krotri.json`
@Suppress("UNCHECKED_CAST")
fun loadBrand(fileName: String): Map<String, Any> = groovy.json.JsonSlurper().parseText(
    providers.fileContents(layout.projectDirectory.file(fileName)).asText.get(),
) as Map<String, Any>

fun safeBrandText(value: String, label: String): String = value.also {
    // U+00A0 keeps "Ky Technologies" on one line; it needs no escaping.
    require(Regex("""[\p{L}\p{N} \u00A0.,\-]+""").matches(it)) { "$label needs escaping: $it" }
}

@Suppress("UNCHECKED_CAST")
fun brandProductNative(brand: Map<String, Any>, product: String, key: String): String = safeBrandText(
    ((brand["products"] as Map<String, Map<String, Any>>).getValue(product).getValue("native") as Map<String, String>)
        .getValue(key),
    "$product.$key",
)

fun brandNative(brand: Map<String, Any>, key: String): String = brandProductNative(brand, "kydrive", key)

@Suppress("UNCHECKED_CAST")
fun brandString(brand: Map<String, Any>, key: String): String = safeBrandText(
    (brand["strings"] as Map<String, String>).getValue(key),
    "strings.$key",
)

fun brandDefaultThemePair(brand: Map<String, Any>, profile: String): String {
    val raw = brand["defaultTheme"] as? String ?: "system"
    return when {
        raw == "system" -> if (profile == "krotri") "heather-pair" else "busnes-pair"
        Regex("""[a-z0-9\-]+""").matches(raw) -> raw
        else -> error("invalid defaultTheme in brand profile $profile: $raw")
    }
}

/** The keys an app trusts for encrypted workspaces, from the JSON file [path], as JSON in a Java string. Empty ones open none. */
fun vaultTrust(path: String): String {
    val keys = groovy.json.JsonSlurper().parseText(providers.fileContents(layout.projectDirectory.file(path)).asText.get())
    return "\"" + groovy.json.JsonOutput.toJson(keys).replace("\\", "\\\\").replace("\"", "\\\"") + "\""
}

val hostedHost = "drive.krotri.app"
val stagingHost = "drive.staging.krotri.app"

val kyBrand = loadBrand("brand-build.json")
val krotriBrand = loadBrand("brand-build-krotri.json")

fun com.android.build.api.dsl.ApplicationProductFlavor.applyBrand(profile: String, brand: Map<String, Any>) {
    val productName = brandNative(brand, "name")
    val launcherLabel = brandNative(brand, "launcherLabel")
    val accountName = brandProductNative(brand, "kyidentity", "name")
    val operatorLine = brandString(brand, "operatorLine")
    val defaultThemePair = brandDefaultThemePair(brand, profile)
    buildConfigField("String", "BRAND_PROFILE", "\"$profile\"")
    buildConfigField("String", "BRAND_NAME", "\"$productName\"")
    buildConfigField("String", "ACCOUNT_NAME", "\"$accountName\"")
    buildConfigField("String", "OPERATOR_LINE", "\"$operatorLine\"")
    buildConfigField("String", "DEFAULT_THEME_PAIR", "\"$defaultThemePair\"")
    // Krotri's hosted origin, legal pages and store-review pairing endpoint; Ky builds have none.
    val krotri = profile == "krotri"
    buildConfigField("String", "HOSTED_SERVER", if (krotri) "\"https://$hostedHost\"" else "\"\"")
    // Where a sign-in's page must be, and the host whose link ends it (src/krotri/AndroidManifest.xml).
    buildConfigField("String", "IDENTITY_ORIGIN", if (krotri) "\"https://id.krotri.app\"" else "\"\"")
    buildConfigField("String", "VAULT_TRUST", if (krotri) vaultTrust("trust/production.json") else "\"\"")
    if (krotri) manifestPlaceholders["signInHost"] = hostedHost
    buildConfigField("String", "REVIEW_PAIR_URL", if (krotri) "\"https://id.demo.krotri.app/review/pair\"" else "\"\"")
    buildConfigField("String", "REVIEW_APP_ORIGIN", if (krotri) "\"https://drive.demo.krotri.app\"" else "\"\"")
    buildConfigField("String", "EULA_URL", if (krotri) "\"https://krotri.com/eula.html\"" else "\"\"")
    buildConfigField("String", "PRIVACY_URL", if (krotri) "\"https://krotri.com/privacy.html\"" else "\"https://busnes.app/privacy.html\"")
    resValue("string", "brand_name", productName)
    resValue("string", "signin_account", "Sign in with $accountName")
    // Under the phone icon: launcherLabel (Drive on Krotri, KyDrive on Ky).
    resValue("string", "app_name", launcherLabel)
    resValue("string", "operator_line", operatorLine)
}

// Every exported component is reachable by any app on the device. The merged manifest must
// export exactly these; checkExportedComponents<Variant> fails on anything else.
val signInCallback = "org.kysecurity.drive.SignInCallbackActivity" // Krotri only: the link that ends a sign-in
val allowedExportedComponents = setOf(
    "org.kysecurity.drive.MainActivity", // launcher
    // Third-party; callers need the platform DUMP permission.
    "androidx.profileinstaller.ProfileInstallReceiver",
)

android {
    namespace = "org.kysecurity.drive"
    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "org.kysecurity.drive"
        minSdk = 31
        targetSdk = 36
        versionCode = 3
        versionName = "0.1.2"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // FLAG_SECURE is unconditional unless the debug type below overrides this.
        buildConfigField("boolean", "ALLOW_SCREENSHOTS", "false")
    }

    buildFeatures {
        buildConfig = true
        resValues = true // brand_name, app_name and operator_line, per flavor
    }

    // F-Droid rejects the Google-encrypted dependency block in an APK; Play reads it from the bundle.
    dependenciesInfo { includeInApk = false }

    // Stripped by its own build. Without this the bytes would depend on whether an NDK is installed.
    packaging { jniLibs.keepDebugSymbols += "**/libgojni.so" }

    flavorDimensions += listOf("brand", "channel")
    productFlavors {
        create("krotri") {
            dimension = "brand"
            isDefault = true
            applyBrand("krotri", krotriBrand)
            manifestPlaceholders["kyBrand"] = "krotri"
        }
        create("ky") {
            dimension = "brand"
            applyBrand("ky", kyBrand)
            manifestPlaceholders["kyBrand"] = "ky"
        }
        create("play") {
            dimension = "channel"
            isDefault = true
            manifestPlaceholders["kyChannel"] = "play"
        }
        create("github") {
            dimension = "channel"
            manifestPlaceholders["kyChannel"] = "github"
        }
        create("fdroid") {
            dimension = "channel"
            manifestPlaceholders["kyChannel"] = "fdroid"
        }
    }

    signingConfigs {
        create("release") {
            val storePath = System.getenv("KY_RELEASE_STORE_FILE")
            if (!storePath.isNullOrBlank()) {
                storeFile = file(storePath)
                storePassword = System.getenv("KY_RELEASE_STORE_PASSWORD")
                keyAlias = System.getenv("KY_RELEASE_KEY_ALIAS")
                keyPassword = System.getenv("KY_RELEASE_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            // Screenshot capture only: ./gradlew :app:assembleDebug -PallowScreenshots=true
            val allowScreenshots = project.findProperty("allowScreenshots") == "true"
            buildConfigField("boolean", "ALLOW_SCREENSHOTS", allowScreenshots.toString())
            // EndToEndTest only (scripts/e2e): the hosted service is the test server that wrote these files.
            // The address is the emulator's own name for its computer, so no such build can name a real server.
            providers.gradleProperty("e2eServer").orNull?.let { dir ->
                fun written(name: String) = File(dir, name).readText().trim()
                val local = Regex("""https?://(10\.0\.2\.2|127\.0\.0\.1):\d+""")
                val origins = mapOf("HOSTED_SERVER" to written("origin"), "IDENTITY_ORIGIN" to written("identity"))
                for ((field, origin) in origins) {
                    require(local.matches(origin)) { "not a test server: $origin" }
                    buildConfigField("String", field, "\"$origin\"")
                }
                buildConfigField("String", "VAULT_TRUST", vaultTrust(File(dir, "trust.json").absolutePath))
            }
        }
        // A debug build for the staging servers, krotriGithub only. It installs next to the released
        // app. A sign-in comes back to it only when it is signed with the key those servers name.
        create("staging") {
            initWith(getByName("debug"))
            // Never this computer's own debug key by accident: the APK comes out unsigned.
            signingConfig = null
            applicationIdSuffix = ".github.staging"
            buildConfigField("String", "HOSTED_SERVER", "\"https://$stagingHost\"")
            buildConfigField("String", "IDENTITY_ORIGIN", "\"https://id.staging.krotri.app\"")
            buildConfigField("String", "VAULT_TRUST", vaultTrust("trust/staging.json"))
            manifestPlaceholders["signInHost"] = stagingHost
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            // The Go library makes these builds run on 64-bit ARM phones only; emulators use debug builds.
            ndk { abiFilters += "arm64-v8a" }
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (!System.getenv("KY_RELEASE_STORE_FILE").isNullOrBlank()) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    lint {
        abortOnError = true
        // Every fatal check targets production code, manifests, and layouts; skipping test sources
        // avoids redundant lintAnalyze*Test tasks across flavors in CI.
        ignoreTestSources = true
        fatal += listOf(
            "UnknownIssueId",
            "ExportedService",
            "ExportedReceiver",
            "ExportedContentProvider",
            "GrantAllUris",
            "UnsafeIntentLaunch",
            "TrustAllX509TrustManager",
            "InsecureBaseConfiguration",
            "CustomX509TrustManager",
            "BadHostnameVerifier",
            "AllowBackup",
            "WorldReadableFiles",
            "WorldWriteableFiles",
            "HardcodedDebugMode",
            "ContentDescription",
            "HardcodedText",
            "LabelFor",
            "SetTextI18n",
        )
    }

    // One directory of certificate-floor fixtures (scripts/tls-fixtures.sh): the unit tests
    // read it from the test classpath, the device tests from the test APK's assets. Nothing
    // under src/main refers to it, so no fixture reaches a shipped APK.
    sourceSets.getByName("androidTest").assets.directories.add("src/test/resources/tls")
    sourceSets.getByName("androidTest").assets.directories.add("trust")

    testOptions {
        unitTests.isIncludeAndroidResources = false
        unitTests.all {
            it.useJUnitPlatform()
            // Jazzer attaches its instrumentation agent at run time.
            it.jvmArgs("-XX:+EnableDynamicAgentLoading")
        }
    }
}

// The Go library that opens encrypted workspaces, built from source on every build that needs it:
// never a prebuilt AAR. The submodule's gitlink is the one place its kydrive-server commit is
// recorded. Only Krotri builds carry it, so kyFdroid needs neither the submodule, Go nor the NDK.
val goCoreNdkVersion = rootProject.layout.projectDirectory.file("gocore/NDK_VERSION").asFile.readText().trim()
val goCoreSource = rootProject.layout.projectDirectory.dir("gocore/kydrive-server")
val goCoreAar = layout.buildDirectory.file("gocore/drivecore.aar")
val goCoreNdk = providers.environmentVariable("ANDROID_NDK_HOME")
    .orElse(androidComponents.sdkComponents.sdkDirectory.map { it.dir("ndk/$goCoreNdkVersion").asFile.absolutePath })
val buildGoCore = tasks.register<Exec>("buildGoCore") {
    group = "build"
    description = "Builds the Go core AAR from the pinned kydrive-server source with gomobile."
    val script = rootProject.layout.projectDirectory.file("scripts/build-gocore.sh")
    inputs.file(script).withPropertyName("script")
    inputs.files(fileTree(goCoreSource) { include("go.mod", "go.sum", "**/*.go"); exclude("web/**") })
        .withPropertyName("goSources").withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.property("ndk", goCoreNdk)
    // The pinned commit is an input too, so a pin move that changes no Go source still rebuilds
    // the AAR and its commit stamp.
    inputs.property(
        "commit",
        providers.exec { commandLine("git", "-C", goCoreSource.asFile.absolutePath, "rev-parse", "HEAD") }
            .standardOutput.asText.map { it.trim() },
    )
    outputs.file(goCoreAar)
    outputs.file(goCoreAar.map { it.asFile.resolveSibling("drivecore.aar.commit") })
    val out = goCoreAar.get().asFile.absolutePath
    commandLine("bash", script.asFile.absolutePath, goCoreSource.asFile.absolutePath, goCoreNdk.get(), out)
}

// No Krotri APK or bundle is packaged when the submodule checkout, its pinned gitlink and the commit
// the AAR was built from disagree, or the checkout has local changes. Tests and lint run without it.
val checkGoCorePin = tasks.register("checkGoCorePin") {
    group = "verification"
    description = "Fails unless the built Go core AAR matches the pinned kydrive-server commit."
    dependsOn(buildGoCore)
    val root = rootProject.layout.projectDirectory.asFile
    val source = goCoreSource.asFile
    val stamp = goCoreAar.map { it.asFile.resolveSibling("drivecore.aar.commit") }
    doLast {
        fun git(dir: java.io.File, vararg args: String): String {
            val p = ProcessBuilder(listOf("git", "-C", dir.absolutePath) + args).redirectErrorStream(true).start()
            val text = p.inputStream.bufferedReader().readText().trim()
            check(p.waitFor() == 0) { "git ${args.joinToString(" ")}: $text" }
            return text
        }
        val pinned = git(root, "ls-tree", "HEAD", "gocore/kydrive-server").split(Regex("\\s+")).getOrNull(2)
        val checkedOut = git(source, "rev-parse", "HEAD")
        val dirty = git(source, "status", "--porcelain")
        val built = stamp.get().readText().trim()
        check(pinned != null && pinned == checkedOut && checkedOut == built && dirty.isEmpty()) {
            "Go core pin mismatch: pinned=$pinned checked out=$checkedOut built=$built" +
                if (dirty.isEmpty()) "" else " (the kydrive-server checkout has local changes)"
        }
    }
}

dependencies {
    "krotriImplementation"(files(goCoreAar).builtBy(buildGoCore))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.material)
    implementation(libs.zxing.embedded)
    // Ed25519 for the signed TLS pin rollover: JCA has EdDSA only from API 33.
    implementation(libs.bouncycastle.bcprov)
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    testImplementation(libs.junit)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jazzer.junit)
    testRuntimeOnly(libs.junit.vintage)
    testRuntimeOnly(libs.junit.launcher)
    testImplementation(libs.org.json)
    testImplementation(libs.bouncycastle.bcpkix)
    // Lint runs from its own classpath, which the root buildscript floors do not reach.
    constraints { libs.bundles.build.tool.floors.get().forEach { add("androidLintTool", it) } }
}

// Only krotriPlay, krotriGithub, krotriFdroid, and kyFdroid are valid; Ky ships only on F-Droid.
androidComponents.beforeVariants { variantBuilder ->
    val brand = variantBuilder.productFlavors.firstOrNull { it.first == "brand" }?.second
    val channel = variantBuilder.productFlavors.firstOrNull { it.first == "channel" }?.second
    val staging = variantBuilder.buildType == "staging"
    if ((brand == "ky" && channel != "fdroid") || (staging && (brand != "krotri" || channel != "github"))) {
        variantBuilder.enable = false
    }
    // The unit tests check the origins this build carries.
    if (staging) {
        (variantBuilder as com.android.build.api.variant.HasHostTestsBuilder)
            .hostTests[com.android.build.api.variant.HostTestBuilder.UNIT_TEST_TYPE]?.enable = true
    }
}

// Screenshot builds only (scripts/screenshots.sh passes -PscreenshotCa): a debuggable APK
// that also trusts the throwaway CA of the script's HTTPS test server, through debug-overrides
// in a generated copy of the network config. src/main and every other build are untouched.
val screenshotCa = providers.gradleProperty("screenshotCa").orNull
androidComponents.onVariants(androidComponents.selector().withBuildType("debug")) { variant ->
    if (screenshotCa == null) return@onVariants
    val dir = layout.buildDirectory.dir("generated/screenshotCa/${variant.name}/res").get().asFile
    File(dir, "raw").mkdirs()
    File(screenshotCa).copyTo(File(dir, "raw/screenshot_ca.pem"), overwrite = true)
    File(dir, "xml").mkdirs()
    val main = file("src/main/res/xml/network_security_config.xml").readText()
    val overrides = """    <debug-overrides><trust-anchors><certificates src="@raw/screenshot_ca" /></trust-anchors></debug-overrides>
</network-security-config>"""
    File(dir, "xml/network_security_config.xml").writeText(main.replace("</network-security-config>", overrides))
    variant.sources.res?.addStaticSourceDirectory(dir.path)
}

// RealServerTest runs only with a built kydrive-server; a different binary must not reuse results.
tasks.withType<Test>().configureEach {
    inputs.property("kydriveServerBin", providers.environmentVariable("KYDRIVE_SERVER_BIN").orElse(""))
    inputs.files("brand-build.json", "brand-build-krotri.json", "src/krotri/res/values/colors.xml", "src/krotri/res/values-night/colors.xml")
        .withPathSensitivity(PathSensitivity.RELATIVE)
}

// Pre-resolves UTP and krotriPlay androidTest Maven artifacts so ci-unit-tests warms the shared
// Gradle cache and parallel read-only emulator jobs (ci-tls-floor, ci-lock-recreation) do not hit
// Maven Central simultaneously.
tasks.register("resolveAndroidTestDependencies") {
    group = "verification"
    description = "Resolves UTP and krotriPlayDebugAndroidTest external Maven artifacts into the Gradle cache."
    val files = project.objects.fileCollection()
    val matchedUtp = mutableListOf<String>()
    configurations.matching { cfg ->
        cfg.isCanBeResolved && (
            cfg.name.contains("unified-test-platform") ||
                cfg.name == "krotriPlayDebugAndroidTestCompileClasspath" ||
                cfg.name == "krotriPlayDebugAndroidTestRuntimeClasspath"
            )
    }.configureEach {
        if (name.contains("unified-test-platform")) {
            matchedUtp += name
        }
        files.from(
            incoming.artifactView {
                componentFilter { it is org.gradle.api.artifacts.component.ModuleComponentIdentifier }
            }.files,
        )
    }
    doLast {
        require(matchedUtp.isNotEmpty()) {
            "Expected at least one AGP unified-test-platform configuration to warm UTP artifacts, found none"
        }
        val resolved = files.files
        require(resolved.isNotEmpty()) { "Expected UTP/androidTest artifacts to resolve, got 0" }
        logger.lifecycle(
            "Resolved {} external instrumentation/UTP artifacts across {} UTP configs: {}",
            resolved.size,
            matchedUtp.size,
            matchedUtp.sorted(),
        )
    }
}

androidComponents.onVariants(androidComponents.selector().withFlavor("brand" to "krotri")) { variant ->
    val packaging = "package${variant.name.replaceFirstChar { it.uppercase() }}"
    tasks.configureEach { if (name == packaging || name == "${packaging}Bundle") dependsOn(checkGoCorePin) }
}

androidComponents.onVariants { variant ->
    val mergedManifest = variant.artifacts.get(SingleArtifact.MERGED_MANIFEST)
    val krotri = variant.productFlavors.any { it.second == "krotri" }
    val allowed = if (krotri) allowedExportedComponents + signInCallback else allowedExportedComponents
    // The link that ends a sign-in belongs to this build's own server, and only staging has another package name.
    val staging = variant.buildType == "staging"
    val expectedHosts = if (krotri) listOf(if (staging) stagingHost else hostedHost) else emptyList()
    val expectedPackage = "org.kysecurity.drive" + if (staging) ".github.staging" else ""
    val gate = tasks.register("checkExportedComponents${variant.name.replaceFirstChar { it.uppercase() }}") {
        group = "verification"
        description = "Fails if the merged manifest exports a component outside the allowlist."
        inputs.file(mergedManifest).withPropertyName("mergedManifest")
        doLast {
            val ns = "http://schemas.android.com/apk/res/android"
            val root = javax.xml.parsers.DocumentBuilderFactory.newInstance()
                .apply { isNamespaceAware = true }
                .newDocumentBuilder()
                .parse(mergedManifest.get().asFile)
                .documentElement
            fun elements(tag: String) = root.getElementsByTagName(tag).let { n -> (0 until n.length).map { n.item(it) as org.w3c.dom.Element } }
            val packageName = root.getAttribute("package")
            if (packageName != expectedPackage) throw GradleException("Expected package $expectedPackage, got $packageName.")
            val hosts = elements("data").map { it.getAttributeNS(ns, "host") }.filter { it.isNotEmpty() }
            if (hosts != expectedHosts) throw GradleException("Links must open only $expectedHosts, got $hosts.")
            val exported = listOf("activity", "activity-alias", "service", "receiver", "provider")
                .flatMap(::elements)
                .filter { it.getAttributeNS(ns, "exported") == "true" }
                .map { it.getAttributeNS(ns, "name") }
                .toSortedSet()
            if (exported != allowed) {
                throw GradleException(
                    "Exported components must be exactly allowedExportedComponents in " +
                        "app/build.gradle.kts. Unexpected: ${exported - allowed}. " +
                        "Listed but not exported: ${allowed - exported}.",
                )
            }
        }
    }
    tasks.named("check") { dependsOn(gate) }
}
