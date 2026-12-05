---
id: java-spring-boot
title: "Spring Boot 3 Integration (Line-by-Line Guide)"
sidebar_label: "Spring Boot Deep Dive"
slug: /sdks/java/spring-boot
---

# Integrating Sentinel SDK with Spring Boot 3

This guide shows how to integrate `io.sentinel.authz:sentinel-sdk` into a **Spring Boot 3 (Java 21)** REST microservice using `@Configuration`, a custom `@SentinelAuthorize` annotation + Spring AOP Aspect, and centralized `@RestControllerAdvice` error handling.

## 1. Spring `@Configuration` Bean Setup

```java
package com.acme.docs.config;

import io.sentinel.authz.SentinelClient;
import io.sentinel.authz.SentinelClientOptions;
import io.sentinel.authz.Transport;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;

@Configuration
public class SentinelConfig {

    @Bean(destroyMethod = "close")
    public SentinelClient sentinelClient(
            @Value("${sentinel.endpoint}") String endpoint,
            @Value("${sentinel.grpc-endpoint:}") String grpcEndpoint,
            @Value("${sentinel.transport:HTTP}") String transport,
            @Value("${sentinel.app-id}") String appId,
            @Value("${sentinel.api-key}") String apiKey) {

        var options = SentinelClientOptions.builder()
                .endpoint(endpoint)
                .transport("GRPC".equalsIgnoreCase(transport) ? Transport.GRPC : Transport.HTTP)
                .defaultAppId(appId)
                .apiKey(apiKey)
                .timeout(Duration.ofSeconds(5));

        if (!grpcEndpoint.isBlank()) {
            options.grpcEndpoint(grpcEndpoint);
        }

        return SentinelClient.create(options);
    }
}
```

### Line-by-Line Explanation
- **`@Bean(destroyMethod = "close")`**: Registers a single thread-safe `SentinelClient` bean for the entire Spring `ApplicationContext` and automatically invokes `close()` during graceful Kubernetes `SIGTERM` shutdown.
- **`@Value("${sentinel.api-key}")`**: Reads `SENTINEL_API_KEY` from Spring Boot externalized configuration (Kubernetes Secret env var or Spring Cloud Config) — never commit API keys to `application.yml`.
- **`.transport(...)`**: Lets operators switch between `HTTP` and `GRPC` per environment via `SENTINEL_TRANSPORT=GRPC` with zero Java code changes.
- **`.timeout(Duration.ofSeconds(5))`**: Protects Tomcat/Netty worker threads from hanging if the network drops.

---

## 2. Declarative `@SentinelAuthorize` Annotation & AOP Aspect

Create a declarative annotation so controllers stay clean and readable:

```java
package com.acme.docs.security;

import java.lang.annotation.*;

@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface SentinelAuthorize {
    String action();
    String resourceType();
    String resourceIdParam() default "id";
}
```

Enforce it with a Spring AOP `@Aspect`:

```java
package com.acme.docs.security;

import io.sentinel.authz.SentinelClient;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.reflect.MethodSignature;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Aspect
@Component
public class SentinelAuthorizationAspect {

    private final SentinelClient sentinel;

    public SentinelAuthorizationAspect(SentinelClient sentinel) {
        this.sentinel = sentinel;
    }

    @Around("@annotation(authz)")
    public Object enforce(ProceedingJoinPoint pjp, SentinelAuthorize authz) throws Throwable {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required");
        }

        String userId = auth.getName();
        String resourceId = extractParam(pjp, authz.resourceIdParam());

        String payload = """
            {
              "principal": { "type": "User", "id": "%s" },
              "action": "%s",
              "resource": { "type": "%s", "id": "%s" }
            }
            """.formatted(userId, authz.action(), authz.resourceType(), resourceId);

        String responseJson = sentinel.authz().can(payload);
        if (!responseJson.contains("\"allowed\":true")) {
            throw new ResponseStatusException(
                HttpStatus.FORBIDDEN,
                "Access denied for action '" + authz.action() + "' on " + authz.resourceType() + " " + resourceId);
        }

        return pjp.proceed();
    }

    private static String extractParam(ProceedingJoinPoint pjp, String paramName) {
        MethodSignature sig = (MethodSignature) pjp.getSignature();
        String[] names = sig.getParameterNames();
        Object[] args = pjp.getArgs();
        for (int i = 0; i < names.length; i++) {
            if (paramName.equals(names[i]) && args[i] != null) {
                return args[i].toString();
            }
        }
        throw new IllegalArgumentException("Missing @SentinelAuthorize param: " + paramName);
    }
}
```

### Line-by-Line Explanation
- **`@Around("@annotation(authz)")`**: Intercepts any Spring `@RestController` or `@Service` method annotated with `@SentinelAuthorize` **before** business logic executes.
- **`SecurityContextHolder.getContext().getAuthentication()`**: Pulls the verified principal from Spring Security (OAuth2 Resource Server / JWT) so callers cannot spoof another user ID.
- **`extractParam(pjp, authz.resourceIdParam())`**: Dynamically extracts `@PathVariable String docId` from the intercepted method arguments.
- **`sentinel.authz().can(payload)`**: Calls Sentinel using the singleton client's `X-Api-Key`. If Cedar evaluates to Deny, throws `403 Forbidden` before `pjp.proceed()` ever runs.

---

## 3. Using `@SentinelAuthorize` in a Spring `@RestController`

```java
package com.acme.docs.web;

import com.acme.docs.security.SentinelAuthorize;
import io.sentinel.authz.SentinelClient;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/documents")
public class DocumentController {

    private final SentinelClient sentinel;

    public DocumentController(SentinelClient sentinel) {
        this.sentinel = sentinel;
    }

    @GetMapping("/{docId}")
    @SentinelAuthorize(action = "View", resourceType = "Document", resourceIdParam = "docId")
    public String getDocument(@PathVariable String docId) {
        return "{\"docId\":\"" + docId + "\",\"status\":\"ok\"}";
    }

    @PutMapping("/{docId}")
    @SentinelAuthorize(action = "Edit", resourceType = "Document", resourceIdParam = "docId")
    public String updateDocument(@PathVariable String docId) {
        return "{\"docId\":\"" + docId + "\",\"updated\":true}";
    }

    @GetMapping("/{docId}/permissions")
    public String getUiPermissions(@PathVariable String docId, Authentication auth) {
        return sentinel.authz().permissions("""
            {
              "principal": { "type": "User", "id": "%s" },
              "resource": { "type": "Document", "id": "%s" }
            }
            """.formatted(auth.getName(), docId), null);
    }
}
```

---

## 4. Global Error Handling (`@RestControllerAdvice`)

```java
package com.acme.docs.web;

import io.sentinel.authz.SentinelException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class SentinelExceptionAdvice {

    @ExceptionHandler(SentinelException.ForbiddenException.class)
    public ProblemDetail handleKeyPolicyDenied(SentinelException.ForbiddenException ex) {
        // Your microservice's App API Key policy denied this Sentinel operation
        return ProblemDetail.forStatusAndDetail(HttpStatus.INTERNAL_SERVER_ERROR, "Sentinel API key policy denied request");
    }

    @ExceptionHandler(SentinelException.UnauthorizedException.class)
    public ProblemDetail handleKeyExpired(SentinelException.UnauthorizedException ex) {
        // Your microservice's App API Key is expired or revoked
        return ProblemDetail.forStatusAndDetail(HttpStatus.SERVICE_UNAVAILABLE, "Sentinel API key expired or revoked");
    }
}
```
