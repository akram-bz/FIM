use std::{collections::HashMap, fs, io::{Read, Write}, os::windows::ffi::OsStringExt, path::Path, thread, time::Duration, sync::mpsc::channel};
// use std::env;
use windows::{Win32::{UI::Shell::{FOLDERID_System, KNOWN_FOLDER_FLAG, SHGetKnownFolderPath}}, core::{PWSTR, Result}};
use sha2::{Digest, Sha256};
use notify::{Event, RecursiveMode, Watcher, WatcherKind, recommended_watcher, EventHandler};


fn get_sysfolder() -> Result<std::path::PathBuf> {
    unsafe {
        let syspath: PWSTR = SHGetKnownFolderPath(&FOLDERID_System, KNOWN_FOLDER_FLAG(0), None)?;
        // Convert PWSTR to OsString, then to PathBuf
        let len = (0..).take_while(|&i|  *syspath.0.offset(i)  != 0).count();
        let slice = std::slice::from_raw_parts(syspath.0, len);
        let os_string = std::ffi::OsString::from_wide(slice);
        Ok(std::path::PathBuf::from(os_string))
    }
}
fn is_important(path: &Path) -> bool {
    match path.extension().and_then(|e| e.to_str()) {
        Some("exe") | Some("dll") | Some("sys") => true,
        _ => false


    }
}


fn event_handler(event: notify::Result<Event>) {
    match event {
        Ok(ev) => println!("Event kind is: {:?}  {:?}", ev.kind, ev.info()),
        Err(e) => eprintln! ("Error watched: {:?}", e)
    }
}

fn win_api_watcher() -> notify::Result<()>{
    let _syspath = get_sysfolder().map_err(|e| notify::Error::generic(&e.to_string()))?;
    let (tx, rx) = channel::<std::result::Result<Event, notify::Error>>();
    let mut watcher = recommended_watcher(tx)?;

    watcher.watch(
        &_syspath,
         RecursiveMode::Recursive);
    
    println!("Watching system files...");

    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(event ) => event_handler(event),
            Err(e) => println!("{:?}", e)
        }
    }
}



fn hash_files(path: &Path) -> std::io::Result <String>{
    let mut file = fs::File::open(&path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];

    loop {
        let n = file.read(&mut buffer)?;

        if n == 0 {
            break;
        }
        hasher.update(&mut buffer[..n])
    }

    Ok(format!("{:x}", hasher.finalize()))
}



fn scan_and_build_hashfile(syspath: &Path, file: &str) -> std::io::Result<()> {
    let mut hashfile = fs::OpenOptions::new()
    .create(true)
    .write(true)
    .truncate(true)
    .open(file)?;

    for entry in fs::read_dir(syspath)? {
        let entry = entry?;
        let path = entry.path();
        if is_important(&path) {
            match hash_files(&path) {
                Ok(hash) =>  writeln!(hashfile, "{}       {}", hash, path.display())?,
                Err(e) => println!("[SKIPPED] ERROR: {e}")

            }

        }
    }
    Ok(())
}

fn load_hashfile(file:&str) ->Result <HashMap<String, String>> {
    
    let mut map = HashMap::new();
    let readfile = fs::read_to_string(file)?;
    for line in readfile.lines() {
        let (hash, path) = match line.split_once("       ") {
            Some(v) => v,
            None => continue,
        };
        let hash = hash.to_string();
        let path = path.trim().to_string();
        map.insert(path, hash);
        
    }


     Ok(map)


}
    
fn comparison() -> Result<()> {

    let _syspath = get_sysfolder()?;

    if Path::new("new_hashfile.txt").exists() {
        fs::remove_file("new_hashfile.txt")?;
    }

    scan_and_build_hashfile(&_syspath, "new_hashfile.txt")?;
    let new_map = load_hashfile("new_hashfile.txt")?;
    let old_map = load_hashfile("hashfile.txt")?;
    for (path, old_hash) in &old_map {
        match new_map.get(path) {
            None => println!("[DELETED] {}", path),
            Some(new_hash) if new_hash != old_hash =>
                println!("[MODIFIED] {}", path),
            _ => {}
        }
    }

    for path in new_map.keys() {
        if !old_map.contains_key(path) {
            println!("[NEW] {}", path);
        }
    }

    Ok(())
}


fn main() -> Result<()> {


    win_api_watcher();

    // let _syspath = get_sysfolder()?;
    // if !Path::new("hashfile.txt").exists() {
    //     scan_and_build_hashfile(&_syspath, "hashfile.txt")?;
    // }
    // loop {
    //     println!("[*] Running integrity check...");

    //     if let Err(e) = comparison() {
    //         eprintln!("[ERROR] {}", e);
    //     }

    //     thread::sleep(Duration::from_secs(300)); // 5 minutes
    Ok(())
}