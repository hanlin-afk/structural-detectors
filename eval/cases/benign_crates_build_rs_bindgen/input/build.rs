use std::env;
use std::path::PathBuf;

fn main() {
    let pkg = pkg_config::probe_library("foo").expect("libfoo");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    cc::Build::new()
        .file("c_src/wrapper.c")
        .include(&pkg.include_paths[0])
        .compile("foo_wrap");

    let bindings = bindgen::Builder::default()
        .header("c_src/wrapper.h")
        .generate()
        .expect("bindings");
    bindings.write_to_file(out_dir.join("bindings.rs")).unwrap();

    println!("cargo:rerun-if-changed=c_src/wrapper.c");
    println!("cargo:rerun-if-changed=c_src/wrapper.h");
}
