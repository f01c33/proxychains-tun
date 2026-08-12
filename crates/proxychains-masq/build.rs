fn main() {
    // Pure-Rust protobuf compile (no system `protoc` required): `protox`
    // parses gun.proto into a FileDescriptorSet, which `prost-build` turns
    // into prost codecs.  Keeps CI/builds free of a protoc dependency.
    let fds = protox::compile(["proto/gun.proto"], ["proto/"]).expect("compile gun.proto");
    prost_build::Config::new()
        .compile_fds(fds)
        .expect("generate prost codecs");
}
