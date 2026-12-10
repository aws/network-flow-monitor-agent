use aya::{include_bytes_aligned, Ebpf};
use aya_log::EbpfLogger;

pub fn load_ebpf_program() -> Result<Ebpf, String> {
    #[cfg(debug_assertions)]
    let bpf = Ebpf::load(include_bytes_aligned!(concat!(env!("BPF_OBJECT_PATH"))));
    #[cfg(not(debug_assertions))]
    let mut bpf = Ebpf::load(include_bytes_aligned!(concat!(env!("BPF_OBJECT_PATH"))));
    match bpf {
        Ok(mut ebpf_program) => {
            let logger = match EbpfLogger::init(&mut ebpf_program) {
                Ok(logger) => logger,
                Err(error) => panic!("failed to initialize eBPF logger: {}", error),
            };
            // aya-log 0.4 no longer drains its ring buffer itself, so poll it here.
            // SAFETY: the logger owns its map FD, and flushing neither closes nor replaces it.
            let mut logger = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    logger,
                    tokio::io::Interest::READABLE,
                )
            }
            .expect("failed to register eBPF logger");
            tokio::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
            Ok(ebpf_program)
        }
        Err(error) => Err(error.to_string()),
    }
}
