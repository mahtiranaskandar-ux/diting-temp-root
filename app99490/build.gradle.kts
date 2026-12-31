@file:Suppress("UnstableApiUsage")

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Keep this independent module's output under the repository-root build/ directory.
layout.buildDirectory.set(rootProject.layout.buildDirectory.dir("app99490"))

val buildInfoSrc = layout.buildDirectory.dir("generated/source/buildInfo")

val generateBuildInfo = tasks.register("generateBuildInfo") {
    description = "Generate com.hawks.cve99490.BuildInfo with the build commit"
    val outputDirectory = buildInfoSrc
    outputs.dir(outputDirectory)
    outputs.upToDateWhen { false }
    doLast {
        val commit = try {
            val process = ProcessBuilder("git", "rev-parse", "--short=12", "HEAD")
                .directory(rootProject.projectDir)
                .redirectErrorStream(true)
                .start()
            val output = process.inputStream.bufferedReader().use { it.readText() }.trim()
            val code = process.waitFor()
            if (code == 0 && output.isNotEmpty()) output else "unknown"
        } catch (t: Throwable) {
            "unknown"
        }
        val directory = outputDirectory.get().asFile.resolve("com/hawks/cve99490")
        directory.mkdirs()
        directory.listFiles()?.forEach { stale -> if (stale.isFile) stale.delete() }
        directory.resolve("BuildInfo.java").writeText(
            buildString {
                appendLine("package com.hawks.cve99490;")
                appendLine()
                appendLine("final class BuildInfo {")
                appendLine("    static final String COMMIT = \"$commit\";")
                appendLine()
                appendLine("    private BuildInfo() {}")
                appendLine("}")
            },
        )
    }
}

android {
    namespace = "com.hawks.cve99490"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }
    buildToolsVersion = "37.0.0"
    defaultConfig {
        applicationId = "com.hawks.cve99490"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets {
        named("main") {
            manifest.srcFile("AndroidManifest.xml")
            java.srcDirs("src", buildInfoSrc.get().asFile.absolutePath)
            res.srcDirs("res")
            assets.srcDirs("assets")
        }
    }
    buildFeatures {
        aidl = true
    }
}

kotlin {
    jvmToolchain(21)
}

tasks.named("preBuild") {
    dependsOn(generateBuildInfo)
}

dependencies {
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.foundation:foundation:1.12.1")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    implementation("top.yukonga.miuix.kmp:miuix-ui:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-nav:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-icons:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-preference:0.9.4")
}
