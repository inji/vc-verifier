package io.mosip.vercred.vcverifier.credentialverifier.types.msomdoc.presentation

import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Number

/** The value of a CBOR integer, or null for any other type or when it does not fit a Long. */
internal fun DataItem?.toLongOrNull(): Long? =
    (this as? Number)?.value?.takeIf { it.bitLength() < Long.SIZE_BITS }?.toLong()
