package com.lumensu.ui.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

class SulogHelperTest {
    private val utc = ZoneId.of("UTC")
    private val unixMillis = 1_767_225_600_000L // 2026-01-01T00:00:00Z
    private val unixNs = "1767225600000000000"

    @Test
    fun newUnixTimestampAndDroppedEventUseSameClock() {
        assertEquals(
            "2026-01-01 00:00:00",
            parseSulogTimestampText(unixNs, zoneId = utc),
        )
        assertEquals(
            "2026-01-01 00:00:00",
            parseSulogTimestampText(unixNs, zoneId = utc, clock = "unix"),
        )

        val lines = listOf(
            """type=daemon_start boot_id="boot-new"""",
            """ts_ns=$unixNs ts_clock=unix seq=1 type=root_execve version=1 retval=0 pid=1 tgid=1 ppid=0 uid=0 euid=0 comm="sh" file="/system/bin/sh" argv=""""",
            """ts_ns=$unixNs ts_clock=unix seq=2 type=dropped dropped=1 first_seq=0 last_seq=0""",
        )
        val entries = parseSulogLines(
            lines = lines,
            currentBootId = "boot-new",
            currentTimeMillis = 1_767_229_200_000L,
            uptimeMillis = 3_600_000L,
            zoneId = utc,
        )
        assertEquals("2026-01-01 00:00:00", entries[1].timestampText)
        assertEquals("2026-01-01 00:00:00", entries[2].timestampText)
    }

    @Test
    fun legacyMonotonicLogsUseCurrentBootOnlyWhenBootIdMatches() {
        val lines = listOf(
            """type=daemon_start boot_id="boot-old"""",
            """ts_ns=300000000000 seq=1 type=root_execve version=1 retval=0 pid=1 tgid=1 ppid=0 uid=0 euid=0 comm="sh" file="/system/bin/sh" argv=""""",
            """ts_ns=600000000000 seq=2 type=dropped dropped=1 first_seq=0 last_seq=0""",
        )
        val historical = parseSulogLines(
            lines = lines,
            currentBootId = "boot-new",
            currentTimeMillis = 1_767_229_200_000L,
            uptimeMillis = 3_600_000L,
            zoneId = utc,
        )
        // Historical monotonic values must not be shifted by today's uptime base.
        assertEquals("uptime 00:05:00", historical[1].timestampText)
        assertEquals("uptime 00:10:00", historical[2].timestampText)

        val current = parseSulogLines(
            lines = listOf("""type=daemon_start boot_id="boot-new"""") + lines.drop(1),
            currentBootId = "boot-new",
            currentTimeMillis = 1_767_229_200_000L,
            uptimeMillis = 3_600_000L,
            zoneId = utc,
        )
        assertEquals("2026-01-01 00:05:00", current[1].timestampText)
        assertEquals("2026-01-01 00:10:00", current[2].timestampText)
    }

    @Test
    fun invalidOrMissingTimestampIsNull() {
        assertNull(parseSulogTimestampText(null, zoneId = utc))
        assertNull(parseSulogTimestampText("not-a-number", zoneId = utc))
        assertNull(parseSulogTimestampText("-1", zoneId = utc))
        assertEquals("uptime 00:00:00", parseSulogTimestampText("0", zoneId = utc))
    }
    @Test
    fun legacyLogWithoutBootIdNeverUsesCurrentBootBase() {
        val lines = listOf(
            """ts_ns=300000000000 seq=1 type=root_execve version=1 retval=0 pid=1 tgid=1 ppid=0 uid=0 euid=0 comm="sh" file="/system/bin/sh" argv=""""",
            """ts_ns=600000000000 seq=2 type=dropped dropped=1 first_seq=0 last_seq=0""",
        )
        val entries = parseSulogLines(
            lines = lines,
            currentBootId = "boot-new",
            currentTimeMillis = 1_767_229_200_000L,
            uptimeMillis = 3_600_000L,
            zoneId = utc,
        )
        assertEquals("uptime 00:05:00", entries[0].timestampText)
        assertEquals(SulogEventType.Dropped, entries[1].eventType)
        assertEquals("uptime 00:10:00", entries[1].timestampText)
    }

    @Test
    fun mixedLegacyAndNewLogsKeepClockAndBootSessionPerLine() {
        val lines = listOf(
            """type=daemon_start boot_id="boot-old"""",
            """ts_ns=300000000000 seq=1 type=root_execve version=1 retval=0 pid=1 tgid=1 ppid=0 uid=0 euid=0 comm="sh" file="/system/bin/sh" argv=""""",
            """ts_ns=600000000000 seq=2 type=dropped dropped=1 first_seq=0 last_seq=0""",
            """type=daemon_start boot_id="boot-new"""",
            """ts_ns=$unixNs ts_clock=unix seq=3 type=root_execve version=1 retval=0 pid=1 tgid=1 ppid=0 uid=0 euid=0 comm="sh" file="/system/bin/sh" argv=""""",
            """ts_ns=$unixNs seq=4 type=root_execve version=1 retval=0 pid=1 tgid=1 ppid=0 uid=0 euid=0 comm="sh" file="/system/bin/sh" argv=""""",
        )
        val entries = parseSulogLines(
            lines = lines,
            currentBootId = "boot-new",
            currentTimeMillis = 1_767_229_200_000L,
            uptimeMillis = 3_600_000L,
            zoneId = utc,
        )
        assertEquals("uptime 00:05:00", entries[1].timestampText)
        assertEquals("uptime 00:10:00", entries[2].timestampText)
        assertEquals("2026-01-01 00:00:00", entries[4].timestampText)
        assertEquals("2026-01-01 00:00:00", entries[5].timestampText)
    }

    @Test
    fun explicitClockMarkerOverridesMagnitudeInference() {
        assertEquals(
            "1970-01-01 00:00:05",
            parseSulogTimestampText("5000000000", zoneId = utc, clock = "unix"),
        )

        val currentTimeMillis = 1_767_229_200_000L
        val uptimeMillis = 3_600_000L
        val bootTimeMillis = currentTimeMillis - uptimeMillis
        val monotonic = parseSulogTimestampText(
            unixNs,
            currentTimeMillis = currentTimeMillis,
            uptimeMillis = uptimeMillis,
            zoneId = utc,
            clock = "monotonic",
            logBootId = "boot-new",
            currentBootId = "boot-new",
        )
        val expected = Instant.ofEpochMilli(bootTimeMillis + unixNs.toLong() / 1_000_000L)
            .atZone(utc)
            .format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.US))
        assertEquals(expected, monotonic)
        assertNotEquals("2026-01-01 00:00:00", monotonic)
    }

    @Test
    fun malformedAndOverflowingTimestampsAreNull() {
        assertNull(parseSulogTimestampText("", zoneId = utc))
        assertNull(parseSulogTimestampText("   ", zoneId = utc))
        assertNull(parseSulogTimestampText("99999999999999999999999999", zoneId = utc))
        assertNull(parseSulogTimestampText("-9223372036854775809", zoneId = utc))
    }

}