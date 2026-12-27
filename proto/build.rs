fn main() {
    // Only build the Swift Secure Enclave bridge on macOS.
    // Linux and Windows builds are completely unaffected.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" {
        return;
    }

    println!("cargo:rerun-if-changed=macos/se_bridge.swift");

    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let triple = match target_arch.as_str() {
        "aarch64" => "arm64-apple-macos12.0",
        "x86_64" => "x86_64-apple-macos12.0",
        other => {
            println!("cargo:warning=unsupported arch for SE bridge: {other}");
            return;
        }
    };

    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR not set");
    let lib_path = format!("{out_dir}/libztlp_se_bridge.a");

    // Resolve SDK root: prefer SDKROOT env, fall back to xcrun.
    let sdk_root = std::env::var("SDKROOT").unwrap_or_else(|_| {
        std::process::Command::new("xcrun")
            .args(["--sdk", "macosx", "--show-sdk-path"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    });

    let mut cmd = std::process::Command::new("swiftc");
    cmd.args([
        "-emit-library",
        "-static",
        "-parse-as-library",
        "-target",
        &triple,
        "-O",
        "macos/se_bridge.swift",
        "-o",
        &lib_path,
    ]);

    if !sdk_root.is_empty() {
        cmd.args(["-sdk", &sdk_root]);
    }

    let status = cmd.status();
    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-search=native={out_dir}");
            println!("cargo:rustc-link-lib=static=ztlp_se_bridge");
            if !sdk_root.is_empty() {
                println!("cargo:rustc-link-search=native={sdk_root}/usr/lib/swift");
            }
            if let Ok(out) = std::process::Command::new("xcrun")
                .args(["--find", "swiftc"])
                .output()
            {
                if out.status.success() {
                    let swiftc_path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if let Some(toolchain_lib) = std::path::Path::new(&swiftc_path)
                        .parent()
                        .and_then(|p| p.parent())
                        .map(|p| p.join("lib/swift/macosx"))
                    {
                        println!("cargo:rustc-link-search=native={}", toolchain_lib.display());
                    }
                }
            }
            println!("cargo:rustc-link-search=native=/usr/lib/swift");
            println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
            println!("cargo:rustc-link-lib=framework=CryptoKit");
            println!("cargo:rustc-link-lib=framework=Security");
            println!("cargo:rustc-link-lib=framework=Foundation");
            println!("cargo:rustc-link-lib=dylib=swiftCore");
            println!("cargo:rustc-link-lib=dylib=swiftFoundation");
            println!("cargo:rustc-link-lib=dylib=swiftDarwin");
            println!("cargo:rustc-link-lib=dylib=swiftDispatch");
            println!("cargo:rustc-link-lib=dylib=swiftObjectiveC");
        }
        Ok(s) => {
            println!(
                "cargo:warning=swiftc exited with status {}; SE bridge not linked",
                s.code().unwrap_or(-1)
            );
        }
        Err(e) => {
            println!("cargo:warning=swiftc not found ({e}); SE bridge not linked");
        }
    }
}
