mod cli;
mod client;
mod ebpf_loader;
mod server;

use clap::Parser;
use log::info;
use netns_rs::NetNs;
use tokio::task::JoinSet;

fn main() {
    env_logger::init();

    let params = cli::Params::parse();
    // Bind the servers in the server netns, then keep the process in the client netns.
    let server_sockets: Vec<_> = (0..params.servers)
        .map(|i| server::bind(params.starting_port.wrapping_add(i.into())))
        .collect();
    NetNs::get(client::CLIENT_NAMESPACE)
        .unwrap()
        .enter()
        .unwrap();

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run(params, server_sockets));
}

async fn run(params: cli::Params, server_sockets: Vec<tokio::net::TcpSocket>) {
    let clients_per_server = 1u8;
    info!(params:serde, clients_per_server; "Starting tcp-tester");

    let mut tasks = JoinSet::new();
    for (i, server_socket) in server_sockets.into_iter().enumerate() {
        let port = params.starting_port.wrapping_add(i as u16);
        tasks.spawn(server::server(server_socket, params.response_delay_ms));

        for _ in 0..clients_per_server {
            info!("Spawning client");
            tasks.spawn(client::start_client_at_rate(
                params.connection_rate,
                port,
                params.traffic_shaping == cli::OnOff::On,
                params.send_data == cli::OnOff::On,
                params.cgroup_path.clone(),
                params.config_file_path.clone(),
            ));
        }
    }

    while let Some(res) = tasks.join_next().await {
        info!("Completed task: {}", res.is_ok())
    }
}
