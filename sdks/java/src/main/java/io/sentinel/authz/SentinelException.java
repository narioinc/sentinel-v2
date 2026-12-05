package io.sentinel.authz;

public class SentinelException extends RuntimeException {
    private final int statusCode;

    public SentinelException(String message, int statusCode) {
        super(message);
        this.statusCode = statusCode;
    }

    public SentinelException(String message, int statusCode, Throwable cause) {
        super(message, cause);
        this.statusCode = statusCode;
    }

    public int getStatusCode() { return statusCode; }

    public static final class ValidationException extends SentinelException {
        public ValidationException(String message) { super(message, 422); }
    }
    public static final class UnauthorizedException extends SentinelException {
        public UnauthorizedException(String message) { super(message, 401); }
    }
    public static final class ForbiddenException extends SentinelException {
        public ForbiddenException(String message) { super(message, 403); }
    }
    public static final class NotFoundException extends SentinelException {
        public NotFoundException(String message) { super(message, 404); }
    }
}
