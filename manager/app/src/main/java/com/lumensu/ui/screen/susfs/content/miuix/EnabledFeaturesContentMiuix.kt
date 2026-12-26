package com.lumensu.ui.screen.susfs.content.miuix

import androidx.compose.runtime.Composable
import com.lumensu.ui.screen.susfs.content.EnabledFeaturesContent
import com.lumensu.ui.screen.susfs.util.EnabledFeature

@Composable
fun EnabledFeaturesContentMiuix(
    enabledFeatures: List<EnabledFeature>,
    onRefresh: () -> Unit,
) = EnabledFeaturesContent(enabledFeatures, onRefresh)
