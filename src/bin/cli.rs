//! polyverso-cli: the console version (scan -> pick -> pair -> record), plus
//! `decode` to re-decode a saved capture.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use polyverso::airplay::{self, AppleTv};
use polyverso::session::{self, Controls, SessionOptions};
use polyverso::util::{app_dir, open_with_default_app};

const QUALITY: [(u32, u32, u32, &str); 5] = [
    (3840, 2160, 30, "4K 30fps (HEVC; huge bitrate - wire up Ethernet!)"),
    (1920, 1080, 30, "1080p 30fps (best over Wi-Fi)"),
    (1280, 720, 30, "720p 30fps"),
    (960, 540, 24, "540p 24fps (less data)"),
    (854, 480, 20, "480p 20fps (lowest data - try if it still buffers)"),
];

fn ask(prompt: &str) -> String {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).unwrap_or(0) == 0 {
        std::process::exit(0); // stdin closed / Ctrl+C at a prompt
    }
    line.trim().to_string()
}

fn usage() {
    println!(
        "PolyVerso {} - mirror your own Apple TV to this PC and record it.\n\n\
         Usage:\n  \
         polyverso-cli                      scan, pair (first time) and record\n  \
         polyverso-cli pair <tv-ip>         pair with a TV by its IP address (if scanning can't find it)\n  \
         polyverso-cli record <tv-ip> [--live] [--audio] [--quality 4k|1080p|720p|540p|480p] [--seconds N]\n                                     record from a TV you already paired with\n  \
         polyverso-cli decode [capture] [secrets]\n                                     re-decode mirror_stream.bin + atv_secrets.json\n  \
         polyverso-cli --help",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    polyverso::log::install_panic_hook();
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let code = match args.first().map(String::as_str) {
        None => rt.block_on(interactive()),
        Some("pair") if args.len() >= 2 => rt.block_on(pair_by_ip(&args[1])),
        Some("record") if args.len() >= 2 => rt.block_on(record_known(&args[1], &args[2..])),
        Some("decode") => {
            let here = app_dir();
            let cap = args.get(1).map(PathBuf::from).unwrap_or_else(|| here.join("mirror_stream.bin"));
            let sec = args.get(2).map(PathBuf::from).unwrap_or_else(|| here.join("atv_secrets.json"));
            match polyverso::capture::decode_capture(&cap, &sec, &here) {
                Ok(_) => 0,
                Err(e) => {
                    eprintln!("{e:#}");
                    1
                }
            }
        }
        Some("-h") | Some("--help") | Some("help") => {
            usage();
            0
        }
        _ => {
            usage();
            2
        }
    };
    std::process::exit(code);
}

fn choose_quality() -> (u32, u32, u32) {
    println!("\nMirror quality (lower = smoother, less buffering):");
    for (i, q) in QUALITY.iter().enumerate() {
        println!("  [{}] {}", i + 1, q.3);
    }
    let ans = ask("Pick [1-5] (Enter = 3): ");
    let idx = ans.parse::<usize>().ok().filter(|n| (1..=5).contains(n)).unwrap_or(3) - 1;
    let q = QUALITY[idx];
    println!("Using {}.", q.3);
    (q.0, q.1, q.2)
}

fn choose(atvs: &[AppleTv]) -> AppleTv {
    println!("\nApple TVs found:\n");
    for (i, a) in atvs.iter().enumerate() {
        let tail = if a.model.is_empty() { String::new() } else { format!("  ({})", a.model) };
        println!("  [{}] {} - {}{tail}", i + 1, a.name, a.address);
    }
    println!();
    if atvs.len() == 1 {
        ask("Press Enter to use it, or Ctrl+C to cancel: ");
        return atvs[0].clone();
    }
    loop {
        let ans = ask(&format!("Pick one [1-{}]: ", atvs.len()));
        if let Ok(n) = ans.parse::<usize>() {
            if (1..=atvs.len()).contains(&n) {
                return atvs[n - 1].clone();
            }
        }
    }
}

async fn interactive() -> i32 {
    println!("Scanning the network for Apple TVs (5s)...");
    println!("(make sure the Apple TV is awake and on the same Wi-Fi as this PC)");
    let atvs = match tokio::task::spawn_blocking(|| airplay::find_apple_tvs(5)).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            println!("\nScan failed: {e:#}");
            return 1;
        }
        Err(e) => {
            println!("\nScan failed: {e}");
            return 1;
        }
    };
    if atvs.is_empty() {
        println!("\nNo Apple TVs found.");
        println!("  - Is the Apple TV awake and on the SAME Wi-Fi/LAN as this PC?");
        println!("  - Some routers isolate wireless clients ('AP isolation'); turn that off.");
        return 1;
    }
    let tv = choose(&atvs);
    println!("\nSelected: {} - {}", tv.name, tv.address);

    let mut creds_db = airplay::load_creds();
    let creds = match creds_db.get(&tv.address) {
        Some(c) => {
            println!("Already paired with this Apple TV (using saved pairing).");
            c.clone()
        }
        None => {
            println!("\nFirst time with this Apple TV - pairing now.");
            println!(">>> Look at the Apple TV: it will show a 4-digit PIN. <<<");
            match airplay::pair(&tv.address, || ask("Enter the 4-digit PIN shown on the TV: ")).await {
                Ok(c) => {
                    creds_db.insert(tv.address.clone(), c.clone());
                    if let Err(e) = airplay::save_creds(&creds_db) {
                        println!("Warning: {e:#}");
                    }
                    println!("Pairing saved - you won't need the PIN again for this TV.");
                    c
                }
                Err(e) => {
                    println!("\nPairing failed: {e:#}");
                    println!("Make sure you typed the PIN shown on the TV. Try again.");
                    return 1;
                }
            }
        }
    };
    record(&tv.address, &creds, true).await
}

async fn pair_by_ip(address: &str) -> i32 {
    println!(">>> Look at the Apple TV: it will show a 4-digit PIN. <<<");
    match airplay::pair(address, || ask("Enter the 4-digit PIN shown on the TV: ")).await {
        Ok(c) => {
            let mut db = airplay::load_creds();
            db.insert(address.to_string(), c);
            match airplay::save_creds(&db) {
                Ok(()) => {
                    println!("Pairing saved. Record with: polyverso-cli record {address}");
                    0
                }
                Err(e) => {
                    println!("Paired, but could not save: {e:#}");
                    1
                }
            }
        }
        Err(e) => {
            println!("\nPairing failed: {e:#}");
            1
        }
    }
}

async fn record_known(address: &str, flags: &[String]) -> i32 {
    match airplay::load_creds().get(address) {
        Some(c) => {
            let mut opts = SessionOptions::new(address, c);
            let mut it = flags.iter();
            while let Some(f) = it.next() {
                match f.as_str() {
                    "--live" => opts.live_view = true,
                    "--audio" => opts.audio = true,
                    "--seconds" => match it.next().and_then(|v| v.parse::<u64>().ok()) {
                        Some(n) if n > 0 => opts.max_seconds = n,
                        _ => {
                            println!("--seconds needs a number of seconds.");
                            return 2;
                        }
                    },
                    "--quality" => {
                        let q = it.next().map(|v| v.to_lowercase()).unwrap_or_default();
                        let idx = match q.as_str() {
                            "4k" | "2160p" => 0,
                            "1080p" => 1,
                            "720p" => 2,
                            "540p" => 3,
                            "480p" => 4,
                            _ => {
                                println!("Unknown quality '{q}' (use 4k, 1080p, 720p, 540p or 480p).");
                                return 2;
                            }
                        };
                        (opts.width, opts.height, opts.fps) = (QUALITY[idx].0, QUALITY[idx].1, QUALITY[idx].2);
                    }
                    other => {
                        println!("Unknown option '{other}'.");
                        return 2;
                    }
                }
            }
            record_with(opts).await
        }
        None => {
            println!("No saved pairing for {address}. Run polyverso-cli with no arguments to scan and pair first.");
            1
        }
    }
}

async fn record(address: &str, creds: &str, ask_options: bool) -> i32 {
    let mut opts = SessionOptions::new(address, creds);
    if ask_options {
        let (w, h, fps) = choose_quality();
        opts.width = w;
        opts.height = h;
        opts.fps = fps;
        opts.live_view = matches!(
            ask("\nAlso open a live view window to watch the TV while recording? [Y/n] ").to_lowercase().as_str(),
            "" | "y"
        );
        if opts.live_view {
            println!("(a window will pop up showing the screen; recording saves regardless. Needs ffmpeg installed.)");
        }
        opts.audio = ask(
            "\nTry to capture AUDIO too? EXPERIMENTAL -- this can make the Apple TV drop the mirror after a few seconds. [y/N] ",
        )
        .to_lowercase()
            == "y";
        if opts.audio {
            println!("(audio is experimental: it may freeze/disconnect the mirror. Leave it off for a rock-solid video recording.)");
        }
    }
    record_with(opts).await
}

async fn record_with(opts: SessionOptions) -> i32 {
    println!("\nStarting the recording session.");
    println!("  * If the Apple TV asks you to enter a code, type 1111 ON THE TV.");
    println!("  * Press Ctrl+C to stop recording.\n");

    let controls = Controls::default();
    let stop = controls.stop.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });
    match session::run_session(opts, controls).await {
        Ok(Some(saved)) => {
            println!("\nYour recording: {}", saved.display());
            if saved.extension().map(|e| e != "mp4").unwrap_or(true) {
                println!("  (install ffmpeg for a double-click .mp4; drag the .h264 into VLC to play)");
            }
            if cfg!(windows) && matches!(ask("Open it now? [Y/n] ").to_lowercase().as_str(), "" | "y") {
                open_with_default_app(&saved);
            }
            0
        }
        Ok(None) => {
            println!("\nNo video was produced - see atv_capture.txt for the session log.");
            1
        }
        Err(e) => {
            println!("\nRecording failed: {e:#}");
            1
        }
    }
}
