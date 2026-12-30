package com.lisavault.app.ui.tools

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Image
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionOnScreen
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.lisavault.app.security.QrDecode
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.lvOutlineBorder
import com.lisavault.app.ui.theme.lvOutlineButtonColors
import com.lisavault.app.ui.theme.lvPrimaryButtonColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.Executors

/**
 * Scan a QR code with the camera, or read one from a picture.
 *
 * Everything is decoded on this phone by ZXing (`QrDecode`): no frame and no picture leaves
 * the process, and there is no Google Play services dependency. The camera runs only while
 * this dialog is open. The picture route uses the system photo picker, which needs no
 * storage permission and hands over only the one picture chosen.
 *
 * [onText] gets whatever a QR said. Return null to accept it (the caller closes the
 * dialog), or a message to show while scanning carries on — "that isn't an authenticator
 * code" should not end the session.
 *
 * A Dialog inherits FLAG_SECURE from the activity window (SecureFlagPolicy.Inherit).
 */
@Composable
fun QrScannerDialog(
    title: String,
    hint: String,
    onText: (String) -> String?,
    onDismiss: () -> Unit,
    /** An optional second way in, under "Choose a picture" — e.g. "Enter a setup key". */
    extraLabel: String? = null,
    onExtra: () -> Unit = {},
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val handle by rememberUpdatedState(onText)
    var message by remember { mutableStateOf<String?>(null) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val text = withContext(Dispatchers.Default) { runCatching { decodePicture(context, uri) }.getOrNull() }
            message = if (text == null) "No QR code found in that picture." else handle(text)
        }
    }

    ScannerDialog(
        title = title,
        cameraReason = "LisaVault uses the camera only on this screen, to read the QR code. Nothing is recorded or sent anywhere.",
        cameraOff = "The camera is switched off for LisaVault. Allow it in your phone's settings, or choose a picture of the QR code.",
        onDismiss = onDismiss,
        analyze = remember {
            // After a hit, rest for a moment: the same code is in the next thirty frames,
            // and a refused code would otherwise flood the screen with its message.
            var quietUntil = 0L
            { image: ImageProxy ->
                try {
                    val now = System.currentTimeMillis()
                    if (now >= quietUntil) {
                        val plane = image.planes[0]
                        val width = image.width
                        val height = image.height
                        val stride = plane.rowStride
                        val buffer = plane.buffer
                        val y = ByteArray(width * height)
                        // Rows can be padded; copy only the picture.
                        for (row in 0 until height) {
                            buffer.position(row * stride)
                            buffer.get(y, row * width, minOf(width, buffer.remaining()))
                        }
                        QrDecode.fromLuminance(y, width, height)?.let { text ->
                            quietUntil = now + 1500
                            // Analyzer thread → main. A refusal shows a message and scanning goes on.
                            scope.launch { message = handle(text) }
                        }
                    }
                } catch (_: Exception) {
                    // One bad frame is not worth a crash; the next one is 30 ms away.
                } finally {
                    image.close()
                }
            }
        },
    ) {
        Text(
            message ?: hint,
            style = MaterialTheme.typography.bodyMedium,
            color = if (message != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedButton(
            colors = lvOutlineButtonColors(), border = lvOutlineBorder(), shape = ControlShape,
            onClick = { picker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Icon(Icons.Filled.Image, contentDescription = null)
            Text("  Choose a picture")
        }
        if (extraLabel != null) {
            TextButton(onClick = onExtra, modifier = Modifier.fillMaxWidth()) { Text(extraLabel) }
        }
    }
}

/**
 * The full-screen camera dialog shared by the QR scanner and the card scanner: title bar,
 * camera permission, the preview, and [bottom] under it.
 *
 * The camera permission is asked for as the screen opens — the person has just tapped
 * "Scan", so a second "Use the camera" tap would be one too many. If it is refused, the
 * screen says so and whatever [bottom] offers (a picture, typing) still works.
 *
 * 🔴 `decorFitsSystemWindows = false` is what makes the insets reach this dialog. Without
 * it the window runs under the navigation bar on Android 15+ and the last button is cut.
 *
 * [analyze] gets every camera frame on a background thread and MUST close it.
 */
@Composable
fun ScannerDialog(
    title: String,
    cameraReason: String,
    cameraOff: String,
    onDismiss: () -> Unit,
    analyze: (ImageProxy) -> Unit,
    bottom: @Composable ColumnScope.() -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    var granted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED,
        )
    }
    var asked by remember { mutableStateOf(false) }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        granted = it
        asked = true
    }
    LaunchedEffect(Unit) { if (!granted) permission.launch(Manifest.permission.CAMERA) }
    val density = LocalDensity.current
    val activityRoot = LocalView.current.rootView
    val screenHeightPx = activityRoot.height
    val bars = ViewCompat.getRootWindowInsets(activityRoot)
        ?.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
    val barTop = bars?.top ?: 0
    val barBottom = bars?.bottom ?: 0
    var topOnScreen by remember { mutableStateOf(barTop) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        // 🔴 A full-screen Dialog cannot be trusted to say where the screen ends. On a Galaxy
        // A17 (Android 17) its content starts below the status bar, is measured as tall as the
        // whole screen, and gets no insets — so the last button fell under the navigation bar.
        // So this measures instead: where the content really starts on the screen, against
        // the activity's own size and system bars (read outside the Dialog).
        Box(
            Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)
                .onGloballyPositioned { topOnScreen = it.positionOnScreen().y.toInt() },
            contentAlignment = Alignment.TopStart,
        ) {
        val start = maxOf(topOnScreen, barTop)
        Surface(
            Modifier.fillMaxWidth()
                .padding(top = with(density) { (start - topOnScreen).toDp() })
                .height(with(density) { (screenHeightPx - barBottom - start).coerceAtLeast(0).toDp() }),
            color = MaterialTheme.colorScheme.background,
        ) {
            Column(Modifier.fillMaxSize()) {
                Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 4.dp, top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(title, style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                    IconButton(onClick = onDismiss) { Icon(Icons.Filled.Close, contentDescription = "Close") }
                }

                // The preview takes what is left AFTER the controls below are measured, so
                // on a short screen it shrinks and the buttons stay whole.
                Box(
                    Modifier.weight(1f).fillMaxWidth().padding(16.dp).clip(ControlShape).background(MaterialTheme.colorScheme.surfaceVariant),
                    contentAlignment = Alignment.Center,
                ) {
                    if (granted) {
                        CameraPreview(lifecycleOwner, analyze)
                    } else {
                        Column(Modifier.padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text(if (asked) cameraOff else cameraReason, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                            if (asked) {
                                // A second refusal makes Android stop showing its question; then this does nothing, and the text above says where to go.
                                Button(colors = lvPrimaryButtonColors(), shape = ControlShape, onClick = { permission.launch(Manifest.permission.CAMERA) }) {
                                    Text("Use the camera")
                                }
                            }
                        }
                    }
                }

                Column(
                    Modifier.fillMaxWidth().padding(horizontal = 16.dp).padding(bottom = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    content = bottom,
                )
            }
        }
        }
    }
}

@Composable
private fun CameraPreview(lifecycleOwner: androidx.lifecycle.LifecycleOwner, analyze: (ImageProxy) -> Unit) {
    val context = LocalContext.current
    val onFrame by rememberUpdatedState(analyze)
    val executor = remember { Executors.newSingleThreadExecutor() }
    val previewView = remember { PreviewView(context).apply { scaleType = PreviewView.ScaleType.FILL_CENTER } }

    DisposableEffect(lifecycleOwner) {
        val future = ProcessCameraProvider.getInstance(context)
        var provider: ProcessCameraProvider? = null
        future.addListener({
            val cameraProvider = runCatching { future.get() }.getOrNull() ?: return@addListener
            provider = cameraProvider
            val preview = Preview.Builder().build().also { it.setSurfaceProvider(previewView.surfaceProvider) }
            val analysis = ImageAnalysis.Builder()
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
            analysis.setAnalyzer(executor) { image -> onFrame(image) }

            runCatching {
                cameraProvider.unbindAll()
                cameraProvider.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            }
        }, ContextCompat.getMainExecutor(context))

        onDispose {
            runCatching { provider?.unbindAll() }
            executor.shutdown()
        }
    }

    AndroidView(factory = { previewView }, modifier = Modifier.fillMaxSize())
}

/** Decode a chosen picture, scaled down so a 50-megapixel photo cannot exhaust memory. */
private fun decodePicture(context: Context, uri: Uri): String? {
    val resolver = context.contentResolver
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
    var sample = 1
    while (maxOf(bounds.outWidth, bounds.outHeight) / sample > 2400) sample *= 2

    val options = BitmapFactory.Options().apply {
        inSampleSize = sample
        inPreferredConfig = Bitmap.Config.ARGB_8888
    }
    val bitmap = resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, options) } ?: return null
    return try {
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        QrDecode.fromArgb(pixels, bitmap.width, bitmap.height)
    } finally {
        bitmap.recycle()
    }
}
