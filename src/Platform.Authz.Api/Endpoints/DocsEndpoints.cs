using System.Net;
using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Platform.Authz.Api.Endpoints;

public static class DocsEndpoints
{
    private static readonly Lazy<string> ProtoSource = new(LoadEmbeddedProto);

    public static IEndpointRouteBuilder MapGrpcDocsEndpoints(this IEndpointRouteBuilder app, string serverRole)
    {
        app.MapGet("/grpc-docs/authz.proto", () =>
            Results.Text(ProtoSource.Value, "text/plain; charset=utf-8"))
            .AllowAnonymous()
            .ExcludeFromDescription();

        app.MapGet("/grpc-docs/schema.json", () => Results.Ok(new
        {
            package = "platform.authz.v1",
            service = "platform.authz.v1.InternalAuthz",
            serverRole,
            grpcPort = 8081,
            reflectionEnabled = true,
            protoDownloadUrl = "/grpc-docs/authz.proto",
            restSwaggerUrl = "/swagger",
            restOpenApiUrl = "/openapi/v1.json",
            methods = new object[]
            {
                new
                {
                    name = "CheckCan",
                    fullName = "platform.authz.v1.InternalAuthz/CheckCan",
                    requestType = "GrpcCanRequest",
                    responseType = "GrpcCanResponse",
                    streaming = "Unary",
                    description = "Evaluates a single authorization decision against the active Cedar policy bundle."
                },
                new
                {
                    name = "CheckCanBatch",
                    fullName = "platform.authz.v1.InternalAuthz/CheckCanBatch",
                    requestType = "GrpcCanBatchRequest",
                    responseType = "GrpcCanBatchResponse",
                    streaming = "Unary",
                    description = "Evaluates a batch of correlated authorization items for one principal in a single RPC."
                }
            }
        }))
        .AllowAnonymous()
        .WithName("GetGrpcDocsSchema")
        .WithTags("Documentation");

        app.MapGet("/grpc-docs", () =>
        {
            var encodedProto = WebUtility.HtmlEncode(ProtoSource.Value);
            var html = $$"""
            <!doctype html>
            <html lang="en">
            <head>
              <meta charset="utf-8" />
              <meta name="viewport" content="width=device-width, initial-scale=1" />
              <title>Sentinel RBAC v3 — gRPC Service Reference</title>
              <style>
                body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }
                header { background: #0f172a; color: #fff; padding: 18px 28px; display: flex; justify-content: space-between; align-items: center; }
                header a { color: #38bdf8; text-decoration: none; font-size: 13px; margin-left: 16px; font-weight: 600; }
                main { max-width: 1080px; margin: 24px auto; padding: 0 20px 48px; }
                .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; background: #d1fae5; color: #065f46; }
                .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; margin-bottom: 18px; }
                h2 { margin: 0 0 12px; font-size: 16px; }
                pre { background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 8px; overflow-x: auto; font-size: 12.5px; line-height: 1.5; }
                table { width: 100%; border-collapse: collapse; font-size: 13px; }
                th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; }
                th { font-size: 11px; text-transform: uppercase; color: #64748b; }
                code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
              </style>
            </head>
            <body>
              <header>
                <div>
                  <strong>Sentinel RBAC v3 — gRPC API Reference</strong>
                  <span class="badge" style="margin-left:10px;">gRPC Server Reflection Enabled</span>
                </div>
                <nav>
                  <a href="/swagger">REST Swagger UI</a>
                  <a href="/openapi/v1.json">OpenAPI JSON</a>
                  <a href="/grpc-docs/authz.proto">Download authz.proto</a>
                  <a href="/grpc-docs/schema.json">gRPC JSON Metadata</a>
                </nav>
              </header>
              <main>
                <div class="card">
                  <h2>Service: <code>platform.authz.v1.InternalAuthz</code> (Port <code>8081</code> · HTTP/2)</h2>
                  <table>
                    <thead>
                      <tr><th>RPC Method</th><th>Type</th><th>Request</th><th>Response</th><th>Purpose</th></tr>
                    </thead>
                    <tbody>
                      <tr>
                        <td><code>CheckCan</code></td><td>Unary</td><td><code>GrpcCanRequest</code></td><td><code>GrpcCanResponse</code></td>
                        <td>Sub-millisecond single authorization check against active Cedar bundle.</td>
                      </tr>
                      <tr>
                        <td><code>CheckCanBatch</code></td><td>Unary</td><td><code>GrpcCanBatchRequest</code></td><td><code>GrpcCanBatchResponse</code></td>
                        <td>Batch authorization check for multiple resources/actions in a single HTTP/2 frame.</td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                <div class="card">
                  <h2>Interactive Discovery via gRPC Server Reflection (<code>grpcurl</code> / Postman / Evans)</h2>
                  <pre># List all exposed gRPC services (via Server Reflection)
            grpcurl -plaintext localhost:8081 list

            # Inspect service methods &amp; message schemas
            grpcurl -plaintext localhost:8081 describe platform.authz.v1.InternalAuthz

            # Invoke CheckCan live
            grpcurl -plaintext -d '{
              "app_id": "app_brand_dam",
              "principal": { "type": "User", "id": "alice" },
              "action": "View",
              "resource": { "type": "Asset", "id": "hero-banner-q4" }
            }' localhost:8081 platform.authz.v1.InternalAuthz/CheckCan</pre>
                </div>

                <div class="card">
                  <h2>Protobuf Contract (<code>authz.proto</code>)</h2>
                  <pre>{{encodedProto}}</pre>
                </div>
              </main>
            </body>
            </html>
            """;
            return Results.Content(html, "text/html; charset=utf-8");
        })
        .AllowAnonymous()
        .ExcludeFromDescription();

        return app;
    }

    private static string LoadEmbeddedProto()
    {
        var asm = Assembly.GetExecutingAssembly();
        using var stream = asm.GetManifestResourceStream("authz.proto");
        if (stream is null)
            return "// authz.proto resource not found";
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
