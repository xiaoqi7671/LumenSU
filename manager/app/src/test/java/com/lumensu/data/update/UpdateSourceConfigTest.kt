package com.lumensu.data.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateSourceConfigTest {

    @Test
    fun defaultSourceReadsTheGitHubReleaseFeed() {
        val source = UpdateSourceDefaults.DEFAULT

        assertEquals(UpdateSourcePlatform.GITHUB, source.platform)
        assertEquals(
            "https://api.github.com/repos/xiaoqi7671/LumenSU/releases/latest",
            source.releasesApiUrl(UpdateSourceDefaults.STABLE_ENDPOINT),
        )
        assertEquals(
            "https://api.github.com/repos/xiaoqi7671/LumenSU/releases/tags/manager-ci",
            source.releasesApiUrl("tags/${UpdateSourceDefaults.CI_TAG}"),
        )
        assertEquals(
            "https://github.com/xiaoqi7671/LumenSU/releases/download/",
            source.downloadUrlPrefix(),
        )
    }

    @Test
    fun devTagReadsItsOwnRelease() {
        assertEquals(
            "https://api.github.com/repos/xiaoqi7671/LumenSU/releases/tags/manager-dev",
            UpdateSourceDefaults.DEFAULT.releasesApiUrl("tags/manager-dev"),
        )
    }

    @Test
    fun theBuiltInSourceIsTheDefault() {
        assertEquals(listOf(UpdateSourceDefaults.DEFAULT), UpdateSourceDefaults.BUILTIN_SOURCES)
        assertTrue(UpdateSourceDefaults.isBuiltinId(UpdateSourceDefaults.GITHUB_ID))
    }
}