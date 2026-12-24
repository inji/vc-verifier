package io.mosip.vercred.vcverifier.utils


import android.annotation.SuppressLint
import android.os.Build
import android.util.Base64.*
import java.util.Base64.*

class Base64Encoder {
    fun encodeToBase64Url(data: ByteArray): String {
        return if (Util.isAndroid()) {
            if (BuildConfig.getVersionSDKInt() >= Build.VERSION_CODES.O) {
                javaBase64UrlEncode(data)
            } else {
                androidBase64UrlEncode(data)
            }
        } else {
            javaBase64UrlEncode(data)
        }
    }

    @SuppressLint("NewApi")
    private fun javaBase64UrlEncode(data: ByteArray): String =
        getUrlEncoder().withoutPadding().encodeToString(data)

    // Android below 8 has no java.util.Base64; URL_SAFE and NO_WRAP make it base64url on one line.
    private fun androidBase64UrlEncode(data: ByteArray): String =
        encodeToString(data, URL_SAFE or NO_PADDING or NO_WRAP)
}

