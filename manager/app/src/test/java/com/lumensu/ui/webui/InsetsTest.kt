package com.lumensu.ui.webui

import org.junit.Assert.assertTrue
import org.junit.Test

class InsetsTest {
    @Test
    fun insetScriptWaitsForDocumentElementWithoutRegisteringNewObservers() {
        val script = Insets(top = 10, bottom = 20, left = 30, right = 40).js
        assertTrue(script.contains("document.documentElement"))
        assertTrue(script.contains("MutationObserver"))
        assertTrue(script.contains("--safe-area-inset-top"))
        assertTrue(script.contains("--safe-area-inset-right"))
        assertTrue(script.contains("--safe-area-inset-bottom"))
        assertTrue(script.contains("--safe-area-inset-left"))
        assertTrue(script.contains("existing"))
        assertTrue(script.contains("window.__lumensuInsetsObserver = null"))
    }
}