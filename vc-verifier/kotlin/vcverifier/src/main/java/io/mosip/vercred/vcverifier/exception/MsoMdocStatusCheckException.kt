package io.mosip.vercred.vcverifier.exception

internal class MsoMdocStatusCheckException(
    val errorCode: String,
    override val message: String
) : RuntimeException(message)
