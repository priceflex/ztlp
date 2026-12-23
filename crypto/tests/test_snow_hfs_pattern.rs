#[test]
fn test_snow_hfs_pattern_parsing() {
    use snow::params::NoiseParams;

    // Try the format from the plan: Noise_XXhfs_25519+MlKem768_ChaChaPoly_BLAKE2s
    // But snow only supports Kyber1024, not ML-KEM-768 yet

    let patterns = vec!["Noise_XXhfs_25519+Kyber1024_ChaChaPoly_BLAKE2s"];

    for p in patterns {
        match p.parse::<NoiseParams>() {
            Ok(params) => println!("✓ Parsed: {}", p),
            Err(e) => println!("✗ Failed: {} - {}", p, e),
        }
    }
}
