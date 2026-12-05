import io.sentinel.authz.*;
import java.time.Duration;

/**
 * Simple Sentinel v2 Java 21 SDK sample.
 *
 * Run:
 *   export SENTINEL_ENDPOINT=http://localhost:8080
 *   export SENTINEL_APP_ID=app_global_corp_hierarchy
 *   export SENTINEL_API_KEY=snt_live_...
 *   cd sdks/java && javac -d target/classes src/main/java/io/sentinel/authz/*.java sample/SentinelSample.java
 *   java -cp target/classes SentinelSample
 */
public final class SentinelSample {
    public static void main(String[] args) {
        String apiKey = System.getenv("SENTINEL_API_KEY");
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalStateException("Set SENTINEL_API_KEY to a scoped App API Key (snt_live_...).");
        }

        String endpoint = System.getenv().getOrDefault("SENTINEL_ENDPOINT", "http://localhost:8080");
        String appId = System.getenv().getOrDefault("SENTINEL_APP_ID", "app_global_corp_hierarchy");
        Transport transport = "grpc".equalsIgnoreCase(System.getenv("SENTINEL_TRANSPORT"))
                ? Transport.GRPC
                : Transport.HTTP;

        try (SentinelClient sentinel = SentinelClient.create(SentinelClientOptions.builder()
                .endpoint(endpoint)
                .transport(transport)
                .defaultAppId(appId)
                .apiKey(apiKey)
                .timeout(Duration.ofSeconds(5)))) {

            String canResult = sentinel.authz().can("""
                {
                  "principal": { "type": "User", "id": "vp_marcus" },
                  "action": "View",
                  "resource": { "type": "Document", "id": "doc_emea_q4_plan" }
                }
                """);
            System.out.println("[Can] " + canResult);

            String permsResult = sentinel.authz().permissions("""
                {
                  "principal": { "type": "User", "id": "dir_priya" },
                  "resource": { "type": "Document", "id": "doc_emea_eng_arch" }
                }
                """, null);
            System.out.println("[Permissions] " + permsResult);
        } catch (SentinelException.ForbiddenException ex) {
            System.err.println("Denied by App API Key policy: " + ex.getMessage());
        } catch (SentinelException.UnauthorizedException ex) {
            System.err.println("Invalid, expired, or revoked API key: " + ex.getMessage());
        }
    }
}
