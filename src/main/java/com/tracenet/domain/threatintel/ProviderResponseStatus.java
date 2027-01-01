package com.tracenet.domain.threatintel;

public enum ProviderResponseStatus {
    SUCCESS,
    NO_DATA,
    NOT_CONFIGURED,
    RATE_LIMITED,
    TIMEOUT,
    ERROR,
    SKIPPED_NON_PUBLIC
}
