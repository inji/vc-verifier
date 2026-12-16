package io.mosip.vercred.vcverifier.credentialverifier.verifier

import com.authlete.cbor.CBORDecoder
import com.authlete.cbor.CBORTaggedItem
import com.authlete.cose.COSESign1
import com.authlete.cose.COSEVerifier
import com.authlete.cose.SigStructureBuilder
import com.authlete.cose.constants.COSEAlgorithms
import com.upokecenter.cbor.CBORObject
import com.upokecenter.cbor.CBORType
import io.mosip.vercred.vcverifier.constants.CredentialVerifierConstants.ED25519_ALGORITHM
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_KID
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_X5T
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_HEADER_X5U
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_SIGN1_ELEMENT_COUNT
import io.mosip.vercred.vcverifier.constants.CwtConstants.CWT_CLAIM_ISS
import io.mosip.vercred.vcverifier.constants.CwtConstants.CWT_TAG
import io.mosip.vercred.vcverifier.constants.CwtConstants.COSE_SIGN1_TAG
import io.mosip.vercred.vcverifier.constants.CwtConstants.X5T_ELEMENT_COUNT
import io.mosip.vercred.vcverifier.exception.PublicKeyNotFoundException
import io.mosip.vercred.vcverifier.exception.SignatureVerificationException
import io.mosip.vercred.vcverifier.exception.UnknownException
import io.mosip.vercred.vcverifier.keyResolver.PublicKeyResolverFactory
import io.mosip.vercred.vcverifier.keyResolver.types.x509.X5tHash
import io.mosip.vercred.vcverifier.keyResolver.types.x509.X5uPublicKeyResolver
import io.mosip.vercred.vcverifier.signature.impl.ED25519SignatureVerifierImpl
import io.mosip.vercred.vcverifier.utils.CwtKeyHeaders
import io.mosip.vercred.vcverifier.utils.Util.hexToBytes
import io.mosip.vercred.vcverifier.utils.Util.parseFullyQualifiedIssuer
import io.mosip.vercred.vcverifier.utils.Util.toCoseBytes
import org.bouncycastle.jcajce.interfaces.EdDSAPublicKey
import java.net.URI
import java.security.PublicKey
import java.util.logging.Logger

class CwtVerifier {

    private val logger = Logger.getLogger(CwtVerifier::class.java.name)

    private fun validateCoseStructure(coseObj: CBORObject) {
        if (!coseObj.HasMostOuterTag(COSE_SIGN1_TAG)) {
            throw SignatureVerificationException("Invalid CWT: expected COSE_Sign1 tag 18")
        }
        if (coseObj.type != CBORType.Array || coseObj.size() != COSE_SIGN1_ELEMENT_COUNT) {
            throw SignatureVerificationException("Invalid COSE_Sign1 structure")
        }
    }

    private fun extractIssuer(claims: CBORObject): URI {
        val ISS = CBORObject.FromObject(CWT_CLAIM_ISS)

        if (!claims.ContainsKey(ISS)) {
            throw SignatureVerificationException("Missing issuer (iss) claim")
        }

        val iss = claims[ISS]
        if (iss.type != CBORType.TextString) {
            throw SignatureVerificationException("Invalid issuer (iss) type")
        }

        return try {
            parseFullyQualifiedIssuer(iss.AsString())
        } catch (exception: IllegalArgumentException) {
            throw SignatureVerificationException(exception.message ?: "Invalid issuer (iss)")
        }
    }
    private fun protectedHeader(coseObj: CBORObject): CBORObject? {
        val protectedBytes = coseObj[0].GetByteString()
        return if (protectedBytes.isEmpty()) null else CBORObject.DecodeFromBytes(protectedBytes)
    }

    // COSE header label 34 (x5t) - RFC 9360: [hashAlg, hashValue]. Protected header only, since it is the signed anchor.
    // A malformed x5t fails verification instead of being ignored.
    private fun extractX5t(coseObj: CBORObject): X5tHash? {
        val X5T = CBORObject.FromObject(COSE_HEADER_X5T)

        val x5t = protectedHeader(coseObj)?.get(X5T) ?: return null
        if (x5t.type != CBORType.Array || x5t.size() != X5T_ELEMENT_COUNT || x5t[1].type != CBORType.ByteString) {
            throw SignatureVerificationException("Invalid x5t header")
        }
        val algorithm: Any = when (x5t[0].type) {
            CBORType.Integer -> x5t[0].AsInt64Value()
            CBORType.TextString -> x5t[0].AsString()
            else -> throw SignatureVerificationException("Invalid x5t hash algorithm")
        }
        return X5tHash(algorithm, x5t[1].GetByteString())
    }

    // COSE header label 35 (x5u) - RFC 9360. Protected x5u is read first, an unprotected x5u only when it is absent.
    // Either way CwtKeyHeaders requires a protected x5t to pin the certificate.
    // A malformed x5u fails verification instead of falling back to the issuer JWKS.
    private fun extractX5u(coseObj: CBORObject): String? {
        val X5U = CBORObject.FromObject(COSE_HEADER_X5U)

        val x5uFromProtectedHeader = protectedHeader(coseObj)?.get(X5U)
        val x5u = x5uFromProtectedHeader ?: coseObj[1]?.get(X5U)
        if (x5u == null) return null
        if (x5u.type != CBORType.TextString) {
            throw SignatureVerificationException("Invalid x5u header")
        }
        return x5u.AsString()
    }

    // kid is chosen by the token creator, so it may only select a key that iss controls.
    // Otherwise anyone could name their own DID or URL and sign as any issuer.
    private fun verificationMethodUri(issuer: URI, kid: String?): URI =
        when (issuer.scheme?.lowercase()) {
            "http", "https" -> URI("${issuer.toString().removeSuffix("/")}/.well-known/jwks.json")
            "did" -> URI.create(didKeyUrl(issuer.toString(), kid))
            else -> issuer
        }

    private fun didKeyUrl(did: String, kid: String?): String = when {
        kid.isNullOrBlank() -> did
        kid.startsWith("#") -> "$did$kid"
        kid == did || kid.startsWith("$did#") -> kid
        kid.startsWith("did:") || kid.contains("://") ->
            throw SignatureVerificationException("CWT kid is not controlled by the issuer")
        else -> "$did#$kid"
    }

    private fun resolvePublicKey(coseObj: CBORObject, issuer: URI, kid: String?): PublicKey {
        val x5u = extractX5u(coseObj)
        if (x5u != null) {
            // RFC 9360: a signed x5t must pin the certificate behind x5u, otherwise the downloaded key is not bound to the token.
            val x5t = extractX5t(coseObj) ?: throw SignatureVerificationException(CwtKeyHeaders.X5U_REQUIRES_PROTECTED_X5T)
            return X5uPublicKeyResolver().resolve(x5u, issuer, x5t)
        }

        val verificationMethod = verificationMethodUri(issuer, kid)
        return PublicKeyResolverFactory().get(verificationMethod, kid)
    }

    private fun extractKid(coseObj: CBORObject): String? {
        val KID = CBORObject.FromObject(COSE_HEADER_KID)

        val protectedBytes = coseObj[0].GetByteString()
        if (protectedBytes.isNotEmpty()) {
            val protected = CBORObject.DecodeFromBytes(protectedBytes)
            val kid = protected[KID]
            if (kid != null && kid.type == CBORType.ByteString) {
                return String(kid.GetByteString(), Charsets.UTF_8)
            }
        }

        val unprotected = coseObj[1]
        val kid = unprotected[KID]
        if (kid != null && kid.type == CBORType.ByteString) {
            return String(kid.GetByteString(), Charsets.UTF_8)
        }

        return null
    }

    private fun extractClaims(coseObj: CBORObject): CBORObject {
        val payloadBytes = coseObj[2].GetByteString()
        val claims = CBORObject.DecodeFromBytes(payloadBytes)

        if (claims.type != CBORType.Map) {
            throw SignatureVerificationException("Invalid CWT claims structure")
        }

        return claims
    }

    private fun verifySignature(
        sign1: COSESign1,
        publicKey: PublicKey
    ): Boolean {
        val isValid = try {
            if (publicKey is EdDSAPublicKey && publicKey.algorithm == ED25519_ALGORITHM &&
                CBORObject.FromObject(sign1.protectedHeader.alg) == CBORObject.FromObject(COSEAlgorithms.EdDSA)
            ) {
                val signedData = SigStructureBuilder().sign1(sign1).build().encode()
                ED25519SignatureVerifierImpl().verify(publicKey, signedData, sign1.signature.value)
            } else {
                COSEVerifier(publicKey).verify(sign1)
            }
        } catch (exception: Exception) {
            throw SignatureVerificationException("CWT signature verification failed: ${exception.message}")
        }

        if (!isValid) {
            throw SignatureVerificationException("CWT signature verification failed")
        }
        return isValid
    }

    private fun requireAndUnwrapCwt(cbor: CBORObject): CBORObject {
        if (!cbor.isTagged || cbor.mostOuterTag.ToInt32Unchecked() != CWT_TAG) {
            throw SignatureVerificationException(
                "Invalid CWT: missing required CBOR tag 61"
            )
        }
        return cbor.UntagOne()
    }


    private fun parseCoseSign1(coseBytes: ByteArray): COSESign1 {
        val item = try {
            CBORDecoder(coseBytes).next()
        } catch (exception: Exception) {
            throw SignatureVerificationException("Invalid COSE_Sign1: ${exception.message}")
        } ?: throw SignatureVerificationException("Empty CBOR input")

        val tagged = item as? CBORTaggedItem
            ?: throw SignatureVerificationException("COSE_Sign1 must be tagged")

        return tagged.tagContent as? COSESign1
            ?: throw SignatureVerificationException("Invalid COSE_Sign1 structure")
    }

    fun verify(credential: String): Boolean {
        logger.info("Received CWT Verification - Start")

        return try {
            val inputBytes = hexToBytes(credential)
            val decoded = CBORObject.DecodeFromBytes(inputBytes)
            val coseObj = requireAndUnwrapCwt(decoded)
            validateCoseStructure(coseObj)
            CwtKeyHeaders.findViolation(protectedHeader(coseObj), coseObj[1])?.let {
                throw SignatureVerificationException(it)
            }
            val sign1 = parseCoseSign1(toCoseBytes(coseObj))
            val claims = extractClaims(coseObj)
            val kid = extractKid(coseObj)

            val issuer = extractIssuer(claims)
            val publicKey = resolvePublicKey(coseObj, issuer, kid)

            verifySignature(sign1, publicKey)
        } catch (exception: Exception) {
            when (exception) {
                is PublicKeyNotFoundException,
                is SignatureVerificationException -> throw exception
                else -> throw UnknownException(
                    "Error while verifying CWT credential: ${exception.message}"
                )
            }
        }
    }
}