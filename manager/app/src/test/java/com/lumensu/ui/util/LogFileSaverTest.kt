package com.lumensu.ui.util

import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Locale
import java.util.TimeZone

class LogFileSaverTest {
    @Test
    fun logFileNamesKeepExistingPrefixesAndTimestampPattern() {
        val previous = TimeZone.getDefault()
        try {
            TimeZone.setDefault(TimeZone.getTimeZone("UTC"))
            assertEquals(
                "LumenSU_install_log_2026-01-01-00-00-00.log",
                buildLogFileName("LumenSU_install_log", 1_767_225_600_000L, Locale.US),
            )
            assertEquals(
                "LumenSU_kernel_flash_log_2026-01-01-00-00-00.log",
                buildLogFileName("LumenSU_kernel_flash_log", 1_767_225_600_000L, Locale.US),
            )
            assertEquals(
                "LumenSU_module_action_log_2026-01-01-00-00-00.log",
                buildLogFileName("LumenSU_module_action_log", 1_767_225_600_000L, Locale.US),
            )
        } finally {
            TimeZone.setDefault(previous)
        }
    }
}