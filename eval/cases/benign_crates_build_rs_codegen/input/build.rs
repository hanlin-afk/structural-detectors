use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

fn main() {
    // Generate a lookup-table source file into OUT_DIR and compile-check it
    // with rustc. Common, benign codegen pattern (autocfg/phf-style).
    let out = env::var("OUT_DIR").unwrap();
    let gen = Path::new(&out).join("tables.rs");
    let mut s = String::from("pub static T: [u32; 4] = [");
    for i in 0..4 { s.push_str(&format!("{},", i * 7)); }
    s.push_str("];\n");
    fs::write(&gen, s).unwrap();
    Command::new("rustc").arg("--emit=metadata").arg(&gen).status().ok();
    println!("cargo:rerun-if-changed=build.rs");
}
