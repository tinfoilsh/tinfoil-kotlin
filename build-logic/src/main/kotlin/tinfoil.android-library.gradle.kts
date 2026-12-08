import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import org.gradle.api.tasks.testing.logging.TestLogEvent
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

// What every module of this SDK that becomes an artifact has in common: an
// Android library in Kotlin, with an explicit API and no warnings, that is
// never packaged in the conformance build.

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    id("maven-publish")
}

// TINFOIL_CONFORMANCE=1, or the tinfoilConformance Gradle property, selects
// the conformance build: TINFOIL_GO_AAR then names a verifier library built
// with MOBILE_BUILD_TAGS=tinfoil_conformance, and the conformance tests are
// compiled against it. That library has two test-only entry points, which
// replace the trust anchors and set the clock, so nothing built in this mode
// may be packaged or published.
val isConformanceBuild: Boolean = providers.environmentVariable("TINFOIL_CONFORMANCE")
    .orElse(providers.gradleProperty("tinfoilConformance"))
    .orNull
    .let { setting ->
        when (setting) {
            null, "", "0" -> false
            "1" -> true
            else -> throw GradleException("TINFOIL_CONFORMANCE must be 1 or 0, not \"$setting\"")
        }
    }
// For the module's own build file.
extra["tinfoilConformanceBuild"] = isConformanceBuild

// The conformance build exists to run instrumented tests. A task that
// packages a library, belongs to the release variant or publishes anything
// is refused before any task runs, in every module, so that the test-only
// verifier library cannot reach an artifact of this SDK: not its own, and
// not, as a dependency, another's.
if (isConformanceBuild) {
    val projectPrefix = "${project.path}:"
    val refusedNames = Regex("(?i).*release.*|publish.*|bundle.*Aar")
    gradle.taskGraph.whenReady {
        val refused = allTasks.map { it.path }
            .filter { it.startsWith(projectPrefix) && refusedNames.matches(it.removePrefix(projectPrefix)) }
        if (refused.isNotEmpty()) {
            throw GradleException(
                "TINFOIL_CONFORMANCE=1 builds against the test-only verifier library, which must never ship, " +
                    "so it only runs the instrumented tests. Refused: ${refused.take(5).joinToString()}" +
                    if (refused.size > 5) " and ${refused.size - 5} more" else "",
            )
        }
    }
}

android {
    compileSdk = 35

    defaultConfig {
        // Android 10, the first whose TLS stack has TLS 1.3, which every
        // connection that is pinned to an attested key uses.
        minSdk = 29
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        // Versions are pinned and bumped deliberately, in their own changes.
        disable += setOf("GradleDependency", "AndroidGradlePluginVersion", "NewerVersionAvailable")
    }

    // Only the release variant is published, with its sources.
    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

// JitPack builds the artifacts from a tag with `publishToMavenLocal` and
// serves them as com.github.tinfoilsh.tinfoil-kotlin:<module>:<tag>; see
// CONTRIBUTING.md. The coordinates are the project's group, name and
// version, from gradle.properties.
afterEvaluate {
    // AGP adds a module's test fixtures to its component. Those of tinfoil
    // replace the trust anchors and the verifier, so they are never
    // published; see AGENTS.md.
    val component = components["release"] as AdhocComponentWithVariants
    val testFixturesVariants = Regex(".*TestFixtures.*(Api|Runtime)Publication")
    configurations.matching { testFixturesVariants.matches(it.name) }.configureEach {
        component.withVariantsFromConfiguration(this) { skip() }
    }
    publishing {
        publications {
            register<MavenPublication>("release") {
                from(component)
                pom {
                    name.set(project.name)
                    url.set("https://github.com/tinfoilsh/tinfoil-kotlin")
                    licenses {
                        license {
                            name.set("Apache-2.0")
                            url.set("https://github.com/tinfoilsh/tinfoil-kotlin/blob/main/LICENSE")
                        }
                    }
                    scm { url.set("https://github.com/tinfoilsh/tinfoil-kotlin") }
                }
            }
        }
    }
}

// A failing test prints its whole stack trace, causes included, so that a
// failure that does not happen again can still be diagnosed from the log.
tasks.withType<Test>().configureEach {
    testLogging {
        events(TestLogEvent.FAILED)
        exceptionFormat = TestExceptionFormat.FULL
        showCauses = true
        showStackTraces = true
    }
}

// The unit tests wait on sockets and clocks more than they compute, so test
// classes run in several JVMs at once, one for every two processors. A JVM's
// state, such as the process's user cache secret, is its own; the tests share
// no files, and their servers listen on ports that the system chooses.
tasks.withType<Test>().configureEach {
    maxParallelForks = (Runtime.getRuntime().availableProcessors() / 2).coerceAtLeast(1)
    maxHeapSize = "1g"
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}
