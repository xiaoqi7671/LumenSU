package com.lumensu.ui.webui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class InsetsTest {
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
    fun insetScriptAppliesAfterRootAppearsAndKeepsSingleObserver() {
        val script = Insets(top = 10, bottom = 20, left = 30, right = 40).js
        val harness = buildString {
            appendLine("const assert = require('assert');")
            appendLine("let observerCount = 0;")
            appendLine("let disconnectCount = 0;")
            appendLine("let root = null;")
            appendLine("const props = {};")
            appendLine("function MutationObserver(cb) {")
            appendLine("  observerCount++;")
            appendLine("  this.cb = cb;")
            appendLine("  this.observe = (target, options) => {")
            appendLine("    assert.strictEqual(target, document);")
            appendLine("    assert.deepStrictEqual(options, { childList: true });")
            appendLine("  };")
            appendLine("  this.disconnect = () => { disconnectCount++; };")
            appendLine("}")
            appendLine("globalThis.MutationObserver = MutationObserver;")
            appendLine("globalThis.document = { get documentElement() { return root; } };")
            appendLine("globalThis.window = globalThis;")
            appendLine(script)
            appendLine("assert.strictEqual(observerCount, 1);")
            appendLine("assert.deepStrictEqual(props, {});")
            // A second injection while the root is still missing must reuse the observer.
            appendLine(script)
            appendLine("assert.strictEqual(observerCount, 1);")
            appendLine("const style = { setProperty(k, v) { props[k] = v; } };")
            appendLine("root = { style };")
            appendLine("const observer = window.__lumensuInsetsObserver;")
            appendLine("observer.cb([], observer);")
            appendLine("assert.deepStrictEqual(props, {")
            appendLine("  '--safe-area-inset-top': '10px',")
            appendLine("  '--safe-area-inset-right': '40px',")
            appendLine("  '--safe-area-inset-bottom': '20px',")
            appendLine("  '--safe-area-inset-left': '30px',")
            appendLine("});")
            appendLine("assert.strictEqual(disconnectCount, 1);")
            appendLine("assert.strictEqual(window.__lumensuInsetsObserver, null);")
            // Re-running after the root exists applies directly and registers no new observer.
            appendLine(script)
            appendLine("assert.strictEqual(observerCount, 1);")
        }

        runNode(harness)
        assertTrue(script.contains("document.documentElement"))
        assertTrue(script.contains("MutationObserver"))
    }
}