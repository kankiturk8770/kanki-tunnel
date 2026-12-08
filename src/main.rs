//! kanki-tunnel: the controller, the agent and the standalone engine in one program.
use kanki_tunnel::{agent, api, controller, run, util};

const USAGE: &str = "kanki-tunnel — Kanki's tunnel service

  kanki-tunnel controller                 run the controller (settings: /etc/kanki-tunnel/controller.env)
  kanki-tunnel pin                        print the controller's certificate pin
  kanki-tunnel enroll --url <https://host:port> --pin <sha256> --join <token>
                                          enroll this machine as an agent (/etc/kanki-tunnel/agent.json)
  kanki-tunnel agent                      run the agent
  kanki-tunnel run <specs.json>           run tunnels from a file, without a controller (SIGHUP reloads)
  kanki-tunnel down                       take every tunnel of this machine down (uninstall)
  kanki-tunnel version";

fn flag(args: &[String], name: &str) -> Result<String, String> {
    let i = args
        .iter()
        .position(|a| a == name)
        .ok_or_else(|| format!("{} is missing\n\n{}", name, USAGE))?;
    args.get(i + 1)
        .cloned()
        .filter(|v| !v.starts_with("--"))
        .ok_or_else(|| format!("{} needs a value", name))
}

fn controller_config() -> Result<controller::Config, String> {
    controller::Config::load(&util::Env::load(controller::ENV_FILE)?)
}

async fn main_inner(args: Vec<String>) -> Result<(), String> {
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    match cmd {
        "controller" => controller::run(controller_config()?).await,
        "pin" => {
            println!("{}", controller::pin(&controller_config()?)?);
            Ok(())
        }
        "enroll" => {
            let id = agent::enroll(
                &flag(&args, "--url")?,
                &flag(&args, "--pin")?,
                &flag(&args, "--join")?,
                agent::CONFIG,
            )
            .await?;
            println!(
                "enrolled as agent {} ({}); start it: systemctl enable --now kanki-tunnel-agent",
                id,
                agent::CONFIG
            );
            Ok(())
        }
        "agent" => agent::run(agent::CONFIG).await,
        "run" => run::run(args.get(2).ok_or(USAGE)?).await,
        "down" => {
            agent::down().await;
            Ok(())
        }
        "version" | "--version" => {
            println!("kanki-tunnel {}", api::VERSION);
            Ok(())
        }
        _ => Err(USAGE.to_string()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("kanki-tunnel: cannot start the runtime: {}", e);
            std::process::exit(1);
        }
    };
    if let Err(e) = rt.block_on(main_inner(args)) {
        eprintln!("kanki-tunnel: {}", e);
        std::process::exit(2);
    }
}
