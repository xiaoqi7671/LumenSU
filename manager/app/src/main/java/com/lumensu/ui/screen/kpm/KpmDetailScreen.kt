package com.lumensu.ui.screen.kpm

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.lumensu.ui.LocalUiMode
import com.lumensu.ui.UiMode
import com.lumensu.ui.navigation3.Navigator
import com.lumensu.ui.viewmodel.KpmDetailViewModel

@Composable
fun KpmDetailScreen(navigator: Navigator, moduleId: String) {
    val viewModel = viewModel<KpmDetailViewModel>(key = moduleId)
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    LaunchedEffect(moduleId) { viewModel.bind(moduleId) }
    LaunchedEffect(state.finished) {
        if (state.finished) navigator.pop()
    }
    when (LocalUiMode.current) {
        UiMode.Miuix -> KpmDetailMiuix(navigator, viewModel, state)
        UiMode.Material -> KpmDetailMaterial(navigator, viewModel, state)
    }
}
