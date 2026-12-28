package com.lumensu.ui.util

import android.content.Context
import android.os.Environment
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

internal fun buildLogFileName(
    fileNamePrefix: String,
    nowMillis: Long = System.currentTimeMillis(),
    locale: Locale = Locale.getDefault(),
): String {
    val date = SimpleDateFormat("yyyy-MM-dd-HH-mm-ss", locale).format(Date(nowMillis))
    return "${fileNamePrefix}_${date}.log"
}

/**
 * Saves a log through [DownloadDestination], which uses MediaStore Downloads on
 * Android 10+ and the app cache + FileProvider on Android 9 and below.
 *
 * If writing or publishing fails, the unfinished destination is deleted so no
 * pending public file is left behind.
 */
internal fun saveLogToDownloads(
    context: Context,
    fileNamePrefix: String,
    content: String,
): String {
    val fileName = buildLogFileName(fileNamePrefix)
    val destination = DownloadDestination.create(context, fileName, "text/plain")
    try {
        destination.openOutputStream().bufferedWriter(Charsets.UTF_8).use { writer ->
            writer.write(content)
        }
        destination.publish()
    } catch (e: Throwable) {
        destination.delete()
        throw e
    }
    return destination.localPath ?: "${Environment.DIRECTORY_DOWNLOADS}/${destination.displayName}"
}