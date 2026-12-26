plugins {
    alias(libs.plugins.agp.app) apply false
    alias(libs.plugins.agp.library) apply false
    alias(libs.plugins.kotlin) apply false
    alias(libs.plugins.compose.compiler) apply false
}

extra["androidMinSdkVersion"] = 24
extra["androidTargetSdkVersion"] = 37
extra["androidCompileSdkVersion"] = 37
extra["androidCompileSdkVersionMinor"] = 2
extra["androidBuildToolsVersion"] = "37.0.0"
extra["androidCompileNdkVersion"] = libs.versions.ndk.get()
extra["androidSourceCompatibility"] = JavaVersion.VERSION_21
extra["androidTargetCompatibility"] = JavaVersion.VERSION_21
extra["managerVersionCode"] = getVersionCode()
extra["managerVersionName"] = getVersionName()

private data class GitResult(val exitCode: Int, val output: String)

private fun runGit(vararg args: String): GitResult {
    val process = try {
        ProcessBuilder(listOf("git") + args)
            .redirectErrorStream(true)
            .start()
    } catch (e: java.io.IOException) {
        throw org.gradle.api.GradleException(
            "Failed to execute git ${args.joinToString(" ")}: ${e.message}", e
        )
    }
    val output = process.inputStream.bufferedReader().use { it.readText() }.trim()
    val exitCode = process.waitFor()
    return GitResult(exitCode, output)
}

private fun gitOrThrow(vararg args: String): String {
    val result = runGit(*args)
    if (result.exitCode != 0) {
        throw org.gradle.api.GradleException(
            "git ${args.joinToString(" ")} failed with exit code ${result.exitCode}: " +
                result.output.ifEmpty { "(no output)" }
        )
    }
    return result.output
}

fun getGitCommitCount(): Int {
    val output = gitOrThrow("rev-list", "--count", "HEAD")
    return output.toIntOrNull()
        ?: throw org.gradle.api.GradleException(
            "Unexpected git rev-list --count HEAD output: $output"
        )
}

fun getGitDescribe(): String {
    // Only version tags. The repository also carries the rolling `manager-ci`
    // tag, and without the pattern it becomes the version name, so every APK
    // was called SukiSU_Nova_manager-ci_<code>-<abi>-release.apk.
    val describedResult = runGit(
        "describe", "--tags", "--always", "--abbrev=0", "--match", "v[0-9]*"
    )
    val described = describedResult.output
    // --always falls back to a commit hash when no version tag is reachable, and a
    // hash in the file name is noise: use the newest version tag instead.
    if (describedResult.exitCode == 0 &&
        described.isNotEmpty() &&
        !described.matches(Regex("^[0-9a-f]{7,40}$"))
    ) {
        return described
    }
    if (describedResult.exitCode != 0 && described.isNotEmpty()) {
        logger.warn("[LumenSU] git describe failed (${describedResult.exitCode}): $described")
    }
    val tags = gitOrThrow("tag", "--list", "v*", "--sort=-v:refname")
    val tag = tags.lineSequence()
        .map { it.trim() }
        .firstOrNull { it.isNotEmpty() }
    if (tag == null) {
        logger.warn("[LumenSU] No v* version tag found; using versionName 'dev'")
        return "dev"
    }
    return tag
}

fun getVersionCode(): Int {
    val commitCount = getGitCommitCount()
    val shallow = runGit("rev-parse", "--is-shallow-repository")
    if (shallow.exitCode == 0 && shallow.output == "true") {
        logger.warn(
            "[LumenSU] Git repository is shallow; versionCode uses shallow commit count ($commitCount)"
        )
    }
    val major = 4
    val end = 996
    return major * 10000 + commitCount + end
}

fun getVersionName(): String {
    return getGitDescribe()
}