use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;
use std::sync::mpsc::{self, TryRecvError};
use std::time::{Duration, Instant};

use capri::exchange::{Provider, ReadExchange, TIMEOUT};
use capri::wire::{Message, Outcome, ResourceName};
use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::linux::{forward, parse_mac, EndpointLink};

const HELP: &str = "Usage:
  capri keygen SEED_FILE
  capri serve INTERFACE PEER_MAC SEED_FILE CLIENT_PUBLIC_KEY_HEX [--via ROUTER_MAC]
  capri read INTERFACE PEER_MAC SEED_FILE PROVIDER_PUBLIC_KEY_HEX RESOURCE [--via ROUTER_MAC]
  capri forward INTERFACE_A NODE_A_MAC INTERFACE_B NODE_B_MAC

Provider console commands: grant RESOURCE, revoke RESOURCE, quit";

pub fn run() -> Result<ExitCode, Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (args, via) = match args.as_slice() {
        [prefix @ .., flag, mac]
            if flag == "--via"
                && matches!(prefix.first().map(String::as_str), Some("serve" | "read")) =>
        {
            (prefix, Some(parse_mac(mac)?))
        }
        all => (all, None),
    };
    match args {
        [mode, seed] if mode == "keygen" => {
            let mut bytes = [0; 32];
            getrandom::getrandom(&mut bytes)?;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(seed)?;
            output.write_all(&bytes)?;
            println!(
                "{}",
                hex::encode(SigningKey::from_bytes(&bytes).verifying_key().to_bytes())
            );
            Ok(ExitCode::SUCCESS)
        }
        [mode, interface, mac, seed, public] if mode == "serve" => {
            let link = EndpointLink::open(interface, parse_mac(mac)?, via)?;
            serve(link, load_seed(seed)?, load_peer_key(public)?)?;
            Ok(ExitCode::SUCCESS)
        }
        [mode, interface, mac, seed, public, name] if mode == "read" => {
            let link = EndpointLink::open(interface, parse_mac(mac)?, via)?;
            match read(
                &link,
                &load_seed(seed)?,
                &load_peer_key(public)?,
                ResourceName::parse(name)?,
            )? {
                Outcome::Allowed(record) => {
                    io::stdout().lock().write_all(&record)?;
                    Ok(ExitCode::SUCCESS)
                }
                Outcome::Denied => {
                    eprintln!("denied");
                    Ok(ExitCode::from(2))
                }
            }
        }
        [mode, interface_a, node_a, interface_b, node_b] if mode == "forward" => {
            forward(
                interface_a,
                parse_mac(node_a)?,
                interface_b,
                parse_mac(node_b)?,
            )?;
            Ok(ExitCode::SUCCESS)
        }
        [] => {
            eprintln!("{HELP}");
            Ok(ExitCode::FAILURE)
        }
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{HELP}");
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, HELP).into()),
    }
}

fn load_seed(path: &str) -> io::Result<SigningKey> {
    let seed: [u8; 32] = fs::read(path)?.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "seed file must contain exactly 32 bytes",
        )
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

fn load_peer_key(public: &str) -> Result<VerifyingKey, Box<dyn Error>> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(public, &mut bytes)?;
    let key = VerifyingKey::from_bytes(&bytes)?;
    if key.is_weak() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "peer public key is weak").into());
    }
    Ok(key)
}

fn announce(message: &str) -> io::Result<()> {
    let mut output = io::stdout().lock();
    writeln!(output, "{message}")?;
    output.flush()
}

fn serve(link: EndpointLink, key: SigningKey, client: VerifyingKey) -> Result<(), Box<dyn Error>> {
    let records = HashMap::from([
        (
            ResourceName::parse("demo/shared")?,
            b"Capri lab record".to_vec(),
        ),
        (
            ResourceName::parse("demo/private")?,
            b"Capri private record".to_vec(),
        ),
    ]);
    let mut provider = Provider::new(key, client, records)?;
    let (input, commands) = mpsc::sync_channel(8);
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            if input.send(line).is_err() {
                break;
            }
        }
    });
    announce("ready")?;

    loop {
        // The same event loop handles control changes, authorization, and the response send.
        match commands.try_recv() {
            Ok(line) => {
                if apply_command(&mut provider, &line?)? {
                    return Ok(());
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => return Ok(()),
        }

        if let Some(frame) = link.receive(Instant::now() + Duration::from_millis(50))? {
            if let Some(reply) = provider.handle(frame.request_id, frame.message, Instant::now())? {
                link.send(frame.request_id, reply)?;
            }
        }
    }
}

fn apply_command(provider: &mut Provider, line: &str) -> io::Result<bool> {
    let mut words = line.split_whitespace();
    let (command, name) = match (words.next(), words.next(), words.next()) {
        (Some("quit"), None, None) => return Ok(true),
        (Some(command @ ("grant" | "revoke")), Some(name), None) => (command, name),
        _ => {
            announce("error expected grant RESOURCE, revoke RESOURCE, or quit")?;
            return Ok(false);
        }
    };
    let name = match ResourceName::parse(name) {
        Ok(name) => name,
        Err(_) => {
            announce("error invalid resource name")?;
            return Ok(false);
        }
    };

    let response = if command == "grant" {
        let success = format!("granted {}", name.as_str());
        if provider.grant(name) {
            success
        } else {
            "error unknown resource".to_owned()
        }
    } else {
        provider.revoke(&name);
        format!("revoked {}", name.as_str())
    };
    announce(&response)?;
    Ok(false)
}

fn read(
    link: &EndpointLink,
    key: &SigningKey,
    provider: &VerifyingKey,
    name: ResourceName,
) -> Result<Outcome, Box<dyn Error>> {
    let mut request_id = [0; 16];
    getrandom::getrandom(&mut request_id)?;
    let deadline = Instant::now() + TIMEOUT;
    link.send(request_id, Message::ReadIntent(name.clone()))?;

    let mut exchange = None;
    while Instant::now() < deadline {
        let Some(frame) = link.receive(deadline)? else {
            continue;
        };
        if frame.request_id != request_id {
            continue;
        }
        match (&exchange, frame.message) {
            (None, Message::Challenge(nonce)) => {
                let read = ReadExchange {
                    request_id,
                    nonce,
                    name: name.clone(),
                };
                link.send(
                    request_id,
                    Message::ReadProof(read.sign_proof(key, provider)),
                )?;
                exchange = Some(read);
            }
            (Some(read), Message::ReadResult { outcome, signature }) => {
                if read.verify_result(&key.verifying_key(), provider, &outcome, &signature)? {
                    return Ok(outcome);
                }
            }
            _ => {}
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "no verified read result before deadline",
    )
    .into())
}
