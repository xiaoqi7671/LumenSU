package com.lumensu.ui.screen.kpm

import android.content.Context
import com.lumensu.ui.util.installKpmModule
import com.lumensu.ui.util.listKpmModules
import com.lumensu.ui.util.uninstallKpmModule
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext


object KpmOperations {

    fun isLoaded(moduleId: String): Boolean? = try {
        listKpmModules().lineSequence().any { it.trim() == moduleId }
    } catch (_: Exception) {
        null
    }

    suspend fun install(
        context: Context,
        tempFile: File,
        moduleId: String,
        embed: Boolean,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            require(isSafeKpmModuleId(moduleId)) { "Unsafe KPM module name" }
            require(tempFile.isFile) { "KPM file not found" }
            require(isValidKpmFile(tempFile)) { "Not a valid KPM/ELF file" }
            if (embed) {
                check(
                    installKpmModule(
                        tempFile.absolutePath,
                        moduleId,
                        stage = "post-fs-data",
                        args = null,
                        load = true,
                    )
                ) { context.getString(com.lumensu.R.string.config_command_rejected) }
            } else {
                check(com.lumensu.ui.util.loadKpmModule(tempFile.absolutePath)) {
                    context.getString(com.lumensu.R.string.config_command_rejected)
                }
            }
        }
    }

    suspend fun uninstall(context: Context, moduleId: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                require(isSafeKpmModuleId(moduleId)) { "Unsafe KPM module name" }
                check(uninstallKpmModule(moduleId)) {
                    context.getString(com.lumensu.R.string.config_command_rejected)
                }
            }
        }
}
