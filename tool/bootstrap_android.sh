#!/usr/bin/env bash
set -euo pipefail

flutter create --platforms=android --org com.whoamidev --project-name vaultreportai .
rm -f test/widget_test.dart

activity_dir="android/app/src/main/kotlin/com/whoamidev/vaultreportai"
mkdir -p "$activity_dir"
cat > "$activity_dir/MainActivity.kt" <<'KOTLIN'
package com.whoamidev.vaultreportai

import android.content.Intent
import android.database.Cursor
import android.net.Uri
import android.provider.OpenableColumns
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterFragmentActivity() {
    private val channelName = "com.whoamidev.vaultreportai/files"
    private val requestCode = 4107
    private var pendingResult: MethodChannel.Result? = null
    private var pendingAction: String? = null
    private var pendingContent: String? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "saveBackup" -> {
                        val content = call.argument<String>("content")
                        if (content == null) {
                            result.error("invalid_argument", "Backup content is required.", null)
                        } else {
                            launchPicker(
                                Intent.ACTION_CREATE_DOCUMENT,
                                "application/octet-stream",
                                "vaultreport-backup.vault",
                                "saveBackup",
                                content,
                                result
                            )
                        }
                    }
                    "openBackup" -> launchPicker(
                        Intent.ACTION_OPEN_DOCUMENT, "*/*", null, "openBackup", null, result
                    )
                    "chooseDocument" -> launchPicker(
                        Intent.ACTION_OPEN_DOCUMENT, "*/*", null, "chooseDocument", null, result
                    )
                    "shareText" -> {
                        val text = call.argument<String>("text")
                        if (text == null) {
                            result.error("invalid_argument", "Text is required.", null)
                        } else {
                            val intent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, text)
                            }
                            startActivity(Intent.createChooser(intent, "Bagikan dengan"))
                            result.success(true)
                        }
                    }
                    else -> result.notImplemented()
                }
            }
    }

    private fun launchPicker(
        action: String,
        mimeType: String,
        title: String?,
        operation: String,
        content: String?,
        result: MethodChannel.Result
    ) {
        if (pendingResult != null) {
            result.error("busy", "A file operation is already in progress.", null)
            return
        }
        val intent = Intent(action).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = mimeType
            if (title != null) putExtra(Intent.EXTRA_TITLE, title)
        }
        try {
            pendingResult = result
            pendingAction = operation
            pendingContent = content
            startActivityForResult(intent, requestCode)
        } catch (error: Exception) {
            clearPending()
            result.error("file_picker_failed", error.message, null)
        }
    }

    @Deprecated("Deprecated in Android")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != this.requestCode) return

        val result = pendingResult ?: return
        val operation = pendingAction
        val uri = data?.data
        try {
            if (resultCode != RESULT_OK || uri == null) {
                result.success(null)
                return
            }
            when (operation) {
                "saveBackup" -> {
                    val content = pendingContent
                        ?: throw IllegalStateException("Backup content is unavailable.")
                    contentResolver.openOutputStream(uri)?.bufferedWriter(Charsets.UTF_8)?.use {
                        it.write(content)
                    } ?: throw IllegalStateException("Could not open the selected file.")
                    result.success(true)
                }
                "openBackup" -> {
                    val content = contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use {
                        it.readText()
                    } ?: throw IllegalStateException("Could not read the selected file.")
                    result.success(content)
                }
                "chooseDocument" -> result.success(displayName(uri))
                else -> result.error("invalid_state", "Unknown file operation.", null)
            }
        } catch (error: Exception) {
            result.error("file_operation_failed", error.message, null)
        } finally {
            clearPending()
        }
    }

    private fun displayName(uri: Uri): String {
        var cursor: Cursor? = null
        try {
            cursor = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            if (cursor != null && cursor.moveToFirst()) {
                val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index >= 0) return cursor.getString(index)
            }
        } finally {
            cursor?.close()
        }
        return uri.lastPathSegment ?: "Dokumen dipilih"
    }

    private fun clearPending() {
        pendingResult = null
        pendingAction = null
        pendingContent = null
    }
}
KOTLIN

python3 - <<'PY'
from pathlib import Path
import re

manifest = Path("android/app/src/main/AndroidManifest.xml")
text = manifest.read_text()
permission = '    <uses-permission android:name="android.permission.USE_BIOMETRIC" />\n'
if "android.permission.USE_BIOMETRIC" not in text:
    text = re.sub(r'(<manifest\b[^>]*>)', r'\1\n' + permission.rstrip(), text, count=1)
manifest.write_text(text)
PY
