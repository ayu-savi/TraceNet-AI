package com.tracenet.domain.threatintel;

public enum IndicatorType {
    IP_ADDRESS,
    DOMAIN,
    URL,
    FILE_HASH_MD5,
    FILE_HASH_SHA1,
    FILE_HASH_SHA256,
    EMAIL_ADDRESS;

    public boolean isHash() {
        return this == FILE_HASH_MD5 || this == FILE_HASH_SHA1 || this == FILE_HASH_SHA256;
    }
}
