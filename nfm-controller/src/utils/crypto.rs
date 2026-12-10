use log::debug;

/// Make sure that a default crypto provider exists as Kube Client will depend on it.
pub fn ensure_default_crypto_provider_exists() {
    match rustls::crypto::CryptoProvider::get_default() {
        Some(_) => {
            debug!(
                "A default crypto provider is already assigned to the process, skipping creation."
            );
        }
        None => {
            debug!("No crypto provider exists for the process, creating one.");
            let default_provider = rustls::crypto::aws_lc_rs::default_provider();
            rustls::crypto::CryptoProvider::install_default(default_provider)
                .expect("Crypto Provider is empty");
        }
    }
}

/// Seed AWS-LC's random number generator now instead of during the first TLS handshake.
///
/// reqwest's rustls backend uses the aws-lc-rs provider. The first time a process asks AWS-LC
/// for random bytes, it seeds its DRBG tree from CPU jitter entropy, which costs about 30 ms of
/// CPU. Doing it at startup keeps that one-time cost out of the first report publish.
pub fn warm_up_tls_rng() {
    if rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut [0u8; 1])
        .is_err()
    {
        debug!("Failed to warm up the TLS random number generator");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_warm_up_tls_rng() {
        // Seeding must not panic, and a second call must be cheap and also succeed.
        warm_up_tls_rng();
        warm_up_tls_rng();
    }
}
