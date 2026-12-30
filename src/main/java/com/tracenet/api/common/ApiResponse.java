package com.tracenet.api.common;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.util.UUID;

@JsonInclude(JsonInclude.Include.NON_NULL)
public class ApiResponse<T> {

    private boolean success;
    private T data;
    private ApiError error;
    private Instant timestamp;
    private String correlationId;

    public ApiResponse() {}

    public ApiResponse(boolean success, T data, ApiError error, Instant timestamp, String correlationId) {
        this.success = success;
        this.data = data;
        this.error = error;
        this.timestamp = timestamp != null ? timestamp : Instant.now();
        this.correlationId = correlationId != null ? correlationId : UUID.randomUUID().toString();
    }

    public static <T> ApiResponse<T> ok(T data) {
        return new ApiResponse<>(true, data, null, Instant.now(), UUID.randomUUID().toString());
    }

    public static <T> ApiResponse<T> error(String code, String message) {
        return new ApiResponse<>(false, null, new ApiError(code, message), Instant.now(), UUID.randomUUID().toString());
    }

    public static <T> ApiResponse<T> error(String code, String message, Object details) {
        return new ApiResponse<>(false, null, new ApiError(code, message, details), Instant.now(), UUID.randomUUID().toString());
    }

    public boolean isSuccess() { return success; }
    public T getData() { return data; }
    public ApiError getError() { return error; }
    public Instant getTimestamp() { return timestamp; }
    public String getCorrelationId() { return correlationId; }

    public static class ApiError {
        private String code;
        private String message;
        private Object details;

        public ApiError() {}
        public ApiError(String code, String message) {
            this.code = code;
            this.message = message;
        }
        public ApiError(String code, String message, Object details) {
            this.code = code;
            this.message = message;
            this.details = details;
        }

        public String getCode() { return code; }
        public String getMessage() { return message; }
        public Object getDetails() { return details; }
    }
}
