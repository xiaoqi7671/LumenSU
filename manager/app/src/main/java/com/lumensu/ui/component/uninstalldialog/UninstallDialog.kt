package com.lumensu.ui.component.uninstalldialog

import androidx.compose.runtime.Composable
import com.lumensu.ui.LocalUiMode
import com.lumensu.ui.UiMode

@Composable
fun UninstallDialog(
    show: Boolean,
    onDismissRequest: () -> Unit
) {
    when (LocalUiMode.current) {
        UiMode.Miuix -> UninstallDialogMiuix(show, onDismissRequest)
        UiMode.Material -> UninstallDialogMaterial(show, onDismissRequest)
    }
}
