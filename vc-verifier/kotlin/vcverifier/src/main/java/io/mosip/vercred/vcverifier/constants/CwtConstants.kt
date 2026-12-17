package io.mosip.vercred.vcverifier.constants

object CwtConstants {
    const val CWT_TAG = 61
    const val COSE_SIGN1_TAG = 18
    const val COSE_SIGN1_ELEMENT_COUNT = 4
    const val X5T_ELEMENT_COUNT = 2

    const val COSE_HEADER_ALG = 1
    const val COSE_HEADER_CRIT = 2
    const val COSE_HEADER_KID = 4
    const val COSE_HEADER_X5T = 34
    const val COSE_HEADER_X5U = 35
    const val COSE_HEADER_X5BAG = 32
    const val COSE_HEADER_X5CHAIN = 33

    const val CWT_CLAIM_ISS = 1
    const val CWT_CLAIM_EXP = 4
    const val CWT_CLAIM_NBF = 5
    const val CWT_CLAIM_IAT = 6
}