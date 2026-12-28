package com.lumensu.ui.webui

import org.junit.Assert.assertEquals
import org.junit.Test

class WebViewBridgeScriptTest {
    private fun runNode(source: String) {
        val process = ProcessBuilder("node", "-")
            .redirectErrorStream(true)
            .start()
        process.outputStream.bufferedWriter(Charsets.UTF_8).use { it.write(source) }
        val output = process.inputStream.bufferedReader(Charsets.UTF_8).readText()
        val exitCode = process.waitFor()
        assertEquals("node test script failed:\n$output", 0, exitCode)
    }

    @Test
    fun bridgeWrapperRetainsIoAndItsStreamConstructorsOnWindow() {
        val script = RETAIN_BRIDGE_WRAPPERS
        val harness = buildString {
            appendLine("const assert = require('assert');")
            appendLine("const io = {};")
            appendLine("const pm = {};")
            appendLine("const fis = {};")
            appendLine("const fos = {};")
            appendLine("const raf = {};")
            appendLine("io.FileInputStream = () => fis;")
            appendLine("io.FileOutputStream = () => fos;")
            appendLine("io.RandomAccessFile = () => raf;")
            appendLine("globalThis.window = globalThis;")
            appendLine("globalThis.window.ksu = { io: () => io, pm: () => pm };")
            appendLine("const existingSymbols = new Set(Object.getOwnPropertySymbols(globalThis));")
            appendLine(script)
            appendLine("const added = Object.getOwnPropertySymbols(globalThis)")
            appendLine("  .filter((key) => !existingSymbols.has(key));")
            appendLine("assert.strictEqual(added.length, 1);")
            appendLine("const retained = globalThis[added[0]];")
            appendLine("assert.strictEqual(retained.length, 5);")
            appendLine("assert.strictEqual(retained[0], io);")
            appendLine("assert.strictEqual(retained[1], pm);")
            appendLine("assert.strictEqual(retained[2], fis);")
            appendLine("assert.strictEqual(retained[3], fos);")
            appendLine("assert.strictEqual(retained[4], raf);")
        }

        runNode(harness)
    }

    @Test
    fun bridgeWrapperDoesNothingWhenBridgeIsNotInstalled() {
        val script = RETAIN_BRIDGE_WRAPPERS
        val harness = buildString {
            appendLine("const assert = require('assert');")
            appendLine("globalThis.window = globalThis;")
            appendLine("delete globalThis.ksu;")
            appendLine("const existingSymbols = new Set(Object.getOwnPropertySymbols(globalThis));")
            appendLine(script)
            appendLine("const added = Object.getOwnPropertySymbols(globalThis)")
            appendLine("  .filter((key) => !existingSymbols.has(key));")
            appendLine("assert.strictEqual(added.length, 0);")
        }

        runNode(harness)
    }
}