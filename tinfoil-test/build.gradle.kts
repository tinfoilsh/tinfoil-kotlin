import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    id("tinfoil.android-library")
}

// Builds the tinfoil artifact's verification reports and attempts for apps'
// tests, as testImplementation. Their constructors are tinfoil's own, which
// this module reaches through CrossArtifact; it has no other code of its own
// and adds nothing to what a client verifies.
android {
    namespace = "sh.tinfoil.test"
}

tasks.withType<KotlinCompile>().configureEach {
    compilerOptions.optIn.add("sh.tinfoil.InternalTinfoilApi")
}

dependencies {
    // The reports, facts and attempts that it builds are tinfoil's types.
    api(project(":tinfoil"))

    testImplementation(libs.junit)
    testImplementation(libs.kotlin.test.junit)
}
