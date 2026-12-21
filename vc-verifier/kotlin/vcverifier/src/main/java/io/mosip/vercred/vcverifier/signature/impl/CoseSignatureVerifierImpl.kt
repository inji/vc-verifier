package io.mosip.vercred.vcverifier.signature.impl

import co.nstant.`in`.cbor.model.DataItem
import com.android.identity.internal.Util
import io.mosip.vercred.vcverifier.exception.SignatureVerificationException
import io.mosip.vercred.vcverifier.signature.SignatureVerifier
import io.mosip.vercred.vcverifier.utils.CborDataItemUtils
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.PublicKey
import java.util.logging.Logger

class CoseSignatureVerifierImpl: SignatureVerifier {
    private val logger = Logger.getLogger(CoseSignatureVerifierImpl::class.java.name)

    override fun verify(
        publicKey: PublicKey,
        signData: ByteArray,
        signature: ByteArray?,
        provider: BouncyCastleProvider?
    ): Boolean {
        val coseSign1 = CborDataItemUtils.fromByteArray(signData)
        val coseSign1CheckSignature =
            Util.coseSign1CheckSignature(coseSign1, byteArrayOf(), publicKey)
        if (!coseSign1CheckSignature)
            throw SignatureVerificationException("Error while doing COSE signature verification with algorithm - ${publicKey.algorithm}")
        return true
    }

    /**
     * Verifies a COSE_Sign1 whose payload is detached (null), over [detachedPayload]
     * (e.g. the mdoc deviceSignature over DeviceAuthenticationBytes).
     * Returns false when the signature does not verify or the structure is not usable.
     */
    fun verifyDetached(publicKey: PublicKey, coseSign1: DataItem, detachedPayload: ByteArray): Boolean =
        try {
            Util.coseSign1CheckSignature(coseSign1, detachedPayload, publicKey)
        } catch (exception: Exception) {
            logger.warning("Detached COSE_Sign1 could not be checked: $exception")
            false
        }
}