package shop

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.webkit.SslErrorHandler
import android.webkit.WebView

class PageActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val web = WebView(this)
        web.settings.javaScriptEnabled = true
        web.settings.allowUniversalAccessFromFileURLs = true // scan: webview-file-access
        web.addJavascriptInterface(Bridge(), "shop") // scan: webview-bridge
        web.loadUrl(intent.getStringExtra("url")!!) // scan: webview-address
        val next = intent.getParcelableExtra<Intent>("next")
        startActivity(next) // scan: intent-redirection
        getSharedPreferences("shared", Context.MODE_WORLD_READABLE) // scan: world-accessible-file
        createPackageContext("shop.plugin", Context.CONTEXT_INCLUDE_CODE or Context.CONTEXT_IGNORE_SECURITY) // scan: foreign-code-loaded
    }

    fun failed(handler: SslErrorHandler) {
        handler.proceed() // scan: certificate-check-off
    }

    fun accounts(): Map<String, String> {
        val credentials = HashMap<String, String>()
        credentials["admin"] = "s3cret-pass" // scan: hardcoded-secret
        return credentials
    }
}
