use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Use vendored protoc so developers and CI don't need system protobuf-compiler installed.
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    std::env::set_var("PROTOC", protoc);

    // Prefer local proto/authz.proto (used in standalone Docker builds) or monorepo source of truth.
    let local_proto = PathBuf::from("proto/authz.proto");
    let repo_proto = PathBuf::from("../../src/Platform.Authz.Contracts/Protos/authz.proto");

    let proto_path = if local_proto.exists() {
        local_proto
    } else if repo_proto.exists() {
        repo_proto
    } else {
        panic!("Could not find authz.proto at proto/authz.proto or ../../src/Platform.Authz.Contracts/Protos/authz.proto");
    };

    let proto_dir = proto_path.parent().expect("proto file has parent dir");
    println!("cargo:rerun-if-changed={}", proto_path.display());

    tonic_build::configure()
        .build_server(true) // enabled for in-process mock gRPC PDP integration tests
        .build_client(true)
        .compile_protos(&[&proto_path], &[proto_dir])?;

    Ok(())
}
