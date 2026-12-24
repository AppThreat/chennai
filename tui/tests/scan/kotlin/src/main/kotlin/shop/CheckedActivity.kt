package shop

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.webkit.SslErrorHandler
import android.webkit.WebView

class CheckedActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val web = WebView(this)
        web.settings.javaScriptEnabled = true
        web.settings.allowUniversalAccessFromFileURLs = false
        web.loadUrl("https://shop.example/search?q=" + intent.getStringExtra("q"))
        val address = intent.getStringExtra("url")
        if (Uri.parse(address).host == "shop.example") {
            web.loadUrl(address!!)
        }
        startActivity(Intent(this, PageActivity::class.java))
        getSharedPreferences("shared", Context.MODE_PRIVATE)
        createPackageContext(packageName, 0)
    }

    fun failed(handler: SslErrorHandler) {
        handler.cancel()
    }
}
