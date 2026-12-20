// -----------------------------------------------------------------------------
//  Forensic image parser for Windows EVTX
//  Opens E01/dd images or mounted volumes, parses NTFS, extracts EVTX files
//  (live + VSS) to temp dir, then delegates to the existing parse_events().
// -----------------------------------------------------------------------------

use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use vshadow::VssVolume;
use crate::parse::{parse_events, is_debug_mode};

const NTFS_SIGNATURE: &[u8] = b"NTFS    ";
const BITLOCKER_SIGNATURE: &[u8] = b"-FVE-FS-";
const EVTX_LOGS_PATH: &[&str] = &["Windows", "System32", "winevt", "Logs"];
const UAL_SUM_PATH: &[&str] = &["Windows", "System32", "LogFiles", "Sum"];
const SCHTASKS_PATH: &[&str] = &["Windows", "System32", "Tasks"];

/// Result of extracting artifacts from a forensic image.
/// Contains separate directories for Windows (EVTX/UAL) and Linux logs.
struct ExtractedArtifacts {
    /// Directory containing extracted EVTX and UAL files (may be empty)
    evtx_dir: PathBuf,
    /// Directory containing extracted Linux log files, if any were found
    linux_logs_dir: Option<PathBuf>,
    /// Directory containing extracted Scheduled Task XML files, if any were found
    tasks_dir: Option<PathBuf>,
    /// Directory containing extracted NTUSER.DAT files for MountPoints2 parsing
    ntuser_dir: Option<PathBuf>,
}

/// Main entry point: parse forensic disk images (Windows + Linux).
/// Auto-detects OS per partition: NTFS→EVTX+UAL+VSS, ext4 / XFS→Linux logs.
/// All sources are extracted to temp directories first, then parsed together into a single CSV.
/// `name-s001` (a split extent) or `name-000001` (a snapshot): the disk
/// they are a part of, `name`. None for any other name. Bytes, not
/// characters, are looked at: a name with letters outside ASCII is a name
/// like any other (it used to end in a panic).
pub(crate) fn vmdk_part_of(stem: &str) -> Option<&str> {
    let dash = stem.rfind('-')?;
    let (base, tail) = (&stem[..dash], &stem[dash + 1..]);
    if base.is_empty() {
        return None;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let extent = tail.strip_prefix('s').or_else(|| tail.strip_prefix('S')).map_or(false, |n| n.len() == 3 && digits(n));
    let snapshot = tail.len() == 6 && digits(tail);
    if extent || snapshot { Some(base) } else { None }
}

/// A name read from inside an image, as one path component here: the
/// image is evidence, and a name holding `\`, `/`, `:` or `..` would be
/// written outside the folder it is extracted to.
pub(crate) fn one_component(name: &str) -> String {
    let s: String = name.chars().map(|c| if matches!(c, '\\' | '/' | ':' | '\0') { '_' } else { c }).collect();
    if s.is_empty() || s == "." || s == ".." { "_".to_string() } else { s }
}

/// An extracted file that could not be written whole (the disk filled
/// up): said once, since every file after it fails the same way.
pub(crate) fn extraction_write_failed(path: &Path, e: &std::io::Error) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        crate::banner::print_warning(&format!(
            "Could not write {} ({}): is the temporary disk full? The files extracted from here on are incomplete and events will be missing from the timeline.",
            path.display(), e
        ));
        crate::mark_failed();
    }
}

/// One image's extraction: what it was and how it went.
struct ImageOutcome {
    result: Result<ExtractedArtifacts, String>,
}

/// Why an image was skipped, as the summary groups it.
/// The unreadable entries one walk of an NTFS index is allowed before it stops.
const UNREAD_INDEX_ENTRIES: u32 = 1024;

/// Counts one unreadable entry of an index walk and says when the walk is to stop. A
/// damaged subnode is skipped and the walk goes on; an entry whose own header is bad is
/// handed back by the `ntfs` crate again and again without moving on (its node iterator
/// returns the error before advancing), so a walk that only skipped would never end.
fn gives_up(unread: &mut u32) -> bool {
    *unread += 1;
    *unread > UNREAD_INDEX_ENTRIES
}

fn skip_category(msg: &str) -> &'static str {
    if msg.contains("Incomplete VMDK") || msg.contains("VMDK descriptor") {
        "descriptor-only (missing -flat.vmdk)"
    } else if msg.contains("streamOptimized VMDK truncated") {
        "streamOptimized truncated"
    } else if msg.contains("streamOptimized VMDK") {
        "streamOptimized broken"
    } else if msg.contains("BitLocker") {
        "BitLocker encrypted"
    } else if msg.contains("No partitions found") {
        "no MBR/GPT partitions"
    } else if msg.contains("No NTFS or Linux") {
        "unsupported filesystem"
    } else if msg.contains("but no forensic artifacts") {
        "no forensic artifacts inside"
    } else if msg.contains("Empty image") || msg.contains("empty image") {
        "empty (0 bytes)"
    } else {
        "other error"
    }
}

/// Extract one image into its temp dir, printing its block of the banner
/// (the header, the partitions, what came out, or why it was skipped).
fn extract_one_image(img_idx: usize, total_images: usize, image_path: &str, base_temp: &Path) -> ImageOutcome {
    // An image is evidence, and evidence can be damaged in ways no check
    // foresaw: whatever goes wrong inside one image ends that image, not
    // the run with the other images in it.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| extract_one_image_inner(img_idx, total_images, image_path, base_temp))) {
        Ok(o) => o,
        Err(p) => {
            let why = p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "unknown".to_string());
            let msg = format!("the image's structures are damaged and it could not be read ({})", why);
            crate::banner::print_warning(&format!("  {}: {}; skipped", image_path, msg));
            ImageOutcome { result: Err(msg) }
        }
    }
}

fn extract_one_image_inner(img_idx: usize, total_images: usize, image_path: &str, base_temp: &Path) -> ImageOutcome {
    let ext = Path::new(image_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    let image_name = Path::new(image_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(image_path)
        .to_string();

    // the reader: what the content says, else the name (a cloud snapshot
    // with no extension, a fixed VHD named .dd)
    let kind = crate::image_kind::kind_of(Path::new(image_path));
    let sniffed = crate::image_kind::sniff(Path::new(image_path)).is_some();
    let named = matches!(ext.as_str(), "e01" | "ex01" | "vmdk" | "vhd" | "vhdx" | "qcow2" | "qcow" | "dd" | "raw" | "img" | "001");
    let format_label = if named { ext.to_uppercase() } else { kind.label().to_string() };

    // For VMDK, the descriptor file is tiny (~1 KB) but the real virtual
    // disk lives in -flat / -s### extent files. Probe the descriptor for
    // the declared capacity so the header shows the real disk size.
    let size_bytes: Option<u64> = if kind == crate::image_kind::ImageKind::Vmdk {
        crate::vmdk::VmdkReader::probe_size(image_path)
            .or_else(|| fs::metadata(image_path).ok().map(|m| m.len()))
    } else if kind == crate::image_kind::ImageKind::Vhd {
        // a dynamic VHD's file size says nothing about the disk
        crate::vhd::VhdReader::probe_size(image_path)
            .or_else(|| fs::metadata(image_path).ok().map(|m| m.len()))
    } else if kind == crate::image_kind::ImageKind::Vhdx {
        crate::vhd::VhdxReader::probe_size(image_path)
            .or_else(|| fs::metadata(image_path).ok().map(|m| m.len()))
    } else if kind == crate::image_kind::ImageKind::Qcow2 {
        // a QCOW2 holds only the clusters that were written
        crate::qcow2::Qcow2Reader::probe_size(image_path)
            .or_else(|| fs::metadata(image_path).ok().map(|m| m.len()))
    } else {
        fs::metadata(image_path).ok().map(|m| m.len())
    };
    let file_size_str = match size_bytes {
        Some(n) => {
            let gb = n as f64 / 1_073_741_824.0;
            if gb >= 1.0 { format!("{:.1} GB", gb) }
            else { format!("{:.0} MB", n as f64 / 1_048_576.0) }
        }
        None => "? size".to_string(),
    };

    crate::banner::print_info("");
    crate::banner::print_phase_result(&format!(
        "Image {}/{}: {} ({}, {})", img_idx + 1, total_images, image_name, format_label, file_size_str
    ));
    crate::banner::print_info(&format!("  {}", image_path));

    let temp_dir = base_temp.join(format!("{}_{}", img_idx, image_name));
    let _ = fs::create_dir_all(&temp_dir);

    use crate::image_kind::ImageKind;
    // its Linux volumes' logs are listed and read in place later (crate::vfs)
    let result = crate::vfs::with_image(image_path, || match kind {
        ImageKind::Ewf => extract_evtx_from_image_ewf(image_path, &temp_dir),
        ImageKind::Vmdk => extract_evtx_from_image_vmdk(image_path, &temp_dir),
        ImageKind::Vhd | ImageKind::Vhdx | ImageKind::Qcow2 => extract_evtx_from_image_vhd(image_path, &temp_dir),
        // nothing in the content and nothing in the name: raw, then E01
        ImageKind::Raw if !sniffed && !named => extract_evtx_from_image_raw(image_path, &temp_dir)
            .or_else(|_| extract_evtx_from_image_ewf(image_path, &temp_dir)),
        ImageKind::Raw => extract_evtx_from_image_raw(image_path, &temp_dir),
    });

    if let Err(e) = &result {
        let msg = e.to_string();
        if msg.contains("Incomplete VMDK") {
            let detail = if let Some(pos) = msg.find("flat extent '") {
                let after = &msg[pos + 13..];
                if let Some(end) = after.find('\'') {
                    format!(" (needs: {})", &after[..end])
                } else { String::new() }
            } else { String::new() };
            crate::banner::print_info(&format!("  Skipped: VMDK descriptor without data file{}", detail));
        } else if msg.contains("Empty image (0 bytes)") {
            crate::banner::print_info(&format!("  Skipped: empty image (0 bytes)"));
        } else {
            crate::banner::print_info(&format!("  Skipped: {}", msg));
        }
        if is_debug_mode() {
            eprintln!("[DEBUG] Full error for {}: {}", image_name, msg);
        }
    }
    ImageOutcome { result }
}

/// Every image extracted, in the images' order. How many at once is found
/// by measuring (`threads::Readers`: the rate coming off the images, the
/// idle cores and the free memory as the ceiling; `--parallel-images`
/// fixes it): one after another when that stays at one (printing as it
/// goes, as always); else as many threads as the pool, each taking the
/// next image only while the images under way are fewer than the
/// controller allows right then, each one's banner lines held back and
/// printed in order as the earliest unfinished image completes.
fn extract_images(images: &[String], first: usize, total_images: usize, base_temp: &Path, medium: crate::threads::Medium) -> Vec<ImageOutcome> {
    let readers = crate::threads::Readers::new(medium);
    let started = std::time::Instant::now();
    let at_once = readers.allowed(0);
    if (at_once <= 1 && crate::threads::asked_images().is_some()) || images.len() <= 1 || (at_once <= 1 && medium == crate::threads::Medium::Rotational && crate::threads::images_cap() <= 1) {
        return images.iter().enumerate().map(|(i, p)| extract_one_image(first + i, total_images, p, base_temp)).collect();
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    let next = AtomicUsize::new(0);
    let under_way = AtomicUsize::new(0);
    // (outcome, its lines) of each image once done, and how many were printed
    let done: Mutex<(Vec<Option<(ImageOutcome, Vec<crate::banner::Line>)>>, usize)> = Mutex::new(((0..images.len()).map(|_| None).collect(), 0));
    std::thread::scope(|scope| {
        for _ in 0..crate::threads::workers().max(2).min(images.len()) {
            scope.spawn(|| loop {
                // wait while the controller has no room for one more
                loop {
                    let busy = under_way.load(Ordering::SeqCst);
                    if busy == 0 || busy < readers.allowed(busy) {
                        if under_way.compare_exchange(busy, busy + 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                            break;
                        }
                        continue;
                    }
                    if next.load(Ordering::SeqCst) >= images.len() {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= images.len() {
                    under_way.fetch_sub(1, Ordering::SeqCst);
                    break;
                }
                crate::banner::capture_start();
                let outcome = extract_one_image(first + i, total_images, &images[i], base_temp);
                let lines = crate::banner::capture_take();
                under_way.fetch_sub(1, Ordering::SeqCst);
                let mut d = done.lock().unwrap();
                d.0[i] = Some((outcome, lines));
                // print the blocks whose turn has come, in order
                while d.1 < images.len() {
                    let k = d.1;
                    match d.0[k].as_ref() {
                        Some((_, lines)) => {
                            crate::banner::replay(lines);
                            d.1 += 1;
                        }
                        None => break,
                    }
                }
            });
        }
    });
    if is_debug_mode() {
        eprintln!("[images] {:.0} MB read from the images in {:.1} s, {} reader(s) allowed at the end", crate::threads::bytes_read() as f64 / 1e6, started.elapsed().as_secs_f64(), readers.allowed(0));
    }
    let (slots, _) = done.into_inner().unwrap();
    slots.into_iter().map(|s| s.expect("every image extracted").0).collect()
}

pub fn parse_image(files: &[String], directories: &[String], all_volumes: bool, output: Option<&String>, include_loose_artifacts: bool) {
    let start_time = std::time::Instant::now();

    // Collect all volume letters from directories and --all-volumes
    let mut volumes: Vec<String> = Vec::new();
    let mut real_dirs: Vec<String> = Vec::new();

    for d in directories {
        if is_drive_letter(d) {
            volumes.push(d.clone());
        } else {
            real_dirs.push(d.clone());
        }
    }

    if all_volumes {
        crate::banner::print_phase("1", "3", "Enumerating NTFS volumes on this system...");
        let system_volumes = enumerate_ntfs_volumes();
        if system_volumes.is_empty() {
            eprintln!("[WARNING] No NTFS volumes found. Are you running as Administrator?");
        } else {
            crate::banner::print_info(&format!("Found {} NTFS volume(s): {}",
                system_volumes.len(),
                system_volumes.join(", ")));
            for v in system_volumes {
                if !volumes.contains(&v) {
                    volumes.push(v);
                }
            }
        }
    }

    // Phase 1: Extract EVTX + UAL from all sources into temp directories
    let mut extracted_dirs: Vec<String> = Vec::new();
    // MASSIVE mode: a file that is not a disk image (a triage or EVTX ZIP, an
    // EVTX, a Linux tarball or log) is loose evidence, read as a folder's
    // would be; before, a ZIP given with -f was opened as an image and its
    // EVTX were lost
    let mut all_image_files: Vec<String> = Vec::new();
    for f in files {
        if include_loose_artifacts && !is_first_image_segment(Path::new(f)) {
            real_dirs.push(f.clone());
        } else {
            all_image_files.push(f.clone());
        }
    }
    // of this run: two masstin at a time used to share the folder, and
    // each emptied it under the other when it started
    let run_temp = crate::space::temp_root().join(format!("masstin_run_{}", std::process::id()));
    let base_temp = run_temp.join("masstin_image_extract");
    // (and what was listed of its images' volumes: crate::vfs)
    crate::vfs::forget(&base_temp);
    let _ = fs::remove_dir_all(&base_temp); // Clean previous runs
    let _ = fs::create_dir_all(&base_temp);
    // Temp dirs where parse-massive extracts forensic images found INSIDE zip
    // archives. Removed at the end of the run.
    let mut zip_img_temps: Vec<PathBuf> = Vec::new();

    // Extract from mounted volumes: filesystem scan for live + raw I/O for VSS
    for vol in &volumes {
        crate::banner::print_phase("1", "3", &format!("Opening mounted volume {}...", vol));
        crate::banner::print_info(&format!("Detected {} as a mounted volume — will extract EVTX + UAL from filesystem and VSS from raw volume", vol));

        let volume_label = vol.trim_end_matches(&['\\', '/'][..]).to_string();

        // 1. Add the mounted path directly for filesystem scanning (EVTX + UAL)
        //    This works reliably on mounted drives, just like parse-windows -d
        //    Note: pass without trailing \ so parse_events doesn't show the VSS tip
        extracted_dirs.push(volume_label.clone());
        crate::banner::print_info("  Live volume: scanning filesystem for EVTX + UAL...");

        // 2. Open raw volume for VSS extraction only
        crate::banner::print_info("  VSS: opening raw volume for shadow copy recovery...");
        // `vol_C`, not `vol_C:`: Windows refuses a folder name with a
        // colon, the folder was never created and the shadow copies of a
        // mounted volume were never extracted
        let temp_dir = base_temp.join(format!("vol_{}", volume_label.replace([':', '\\', '/', '.'], "")));
        let _ = fs::create_dir_all(&temp_dir);

        match extract_vss_only_from_volume(&volume_label, &temp_dir) {
            Ok(Some(dir)) => {
                let dir_str = dir.to_string_lossy().to_string();
                crate::banner::print_phase_result("VSS EVTX extracted from volume");
                extracted_dirs.push(dir_str);
            }
            Ok(None) => {
                crate::banner::print_info("  No VSS stores found or no EVTX in VSS");
            }
            Err(e) => {
                crate::banner::print_info(&format!("  VSS extraction failed: {}", e));
            }
        }
    }

    // Scan real directories for forensic images (E01, VMDK, dd, raw)
    if !real_dirs.is_empty() {
        let image_extensions = ["e01", "ex01", "vmdk", "vhd", "vhdx", "qcow2", "qcow", "dd", "raw", "img", "001"];
        let mut discovered: Vec<String> = Vec::new();

        let sp = crate::banner::create_spinner("Scanning for forensic images...");
        let mut dirs_scanned: usize = 0;
        for dir in &real_dirs {
            scan_for_images(Path::new(dir), &image_extensions, &mut discovered, 0, &sp, &mut dirs_scanned);
        }
        sp.finish_and_clear();

        if !discovered.is_empty() {
            // Deduplicate: for E01 split files, only keep the .E01 (not .E02, .E03...)
            // For VMDK split, only keep the descriptor (not -s001, -s002...)
            let filtered: Vec<String> = discovered.into_iter().filter(|p| {
                let name = Path::new(p).file_name().and_then(|n| n.to_str()).unwrap_or("");
                let lower = name.to_lowercase();
                // Skip E01 segment files (.e02, .e03, etc.)
                if lower.ends_with(".e01") || lower.ends_with(".ex01") { return true; }
                // Skip VMDK split extents, snapshots, and flat data files — only keep base descriptors
                if lower.ends_with(".vmdk") {
                    let stem = Path::new(p).file_stem().and_then(|s| s.to_str()).unwrap_or("");
                    let stem_lower = stem.to_lowercase();
                    // Skip flat data files: name-flat.vmdk
                    if stem_lower.ends_with("-flat") { return false; }
                    // Skip change tracking block files: name-ctk.vmdk
                    if stem_lower.ends_with("-ctk") { return false; }
                    // Split extents (name-sNNN.vmdk) and VMware snapshots
                    // (name-NNNNNN.vmdk) are parts of the disk `name.vmdk`
                    // and are read through it: skipped when that disk is
                    // there. A disk that only looks like one (`web-s1.vmdk`,
                    // `host-0123456.vmdk`, no `web.vmdk` beside it) is read.
                    if let Some(base) = vmdk_part_of(stem) {
                        if Path::new(p).with_file_name(format!("{}.vmdk", base)).exists() {
                            return false;
                        }
                    }
                    return true;
                }
                // For dd/raw/img, keep all
                true
            }).collect();

            crate::banner::print_phase_result(&format!(
                "{} forensic image(s) found in scanned directories", filtered.len()
            ));

            // List images numbered
            for (i, img) in filtered.iter().enumerate() {
                let name = Path::new(img).file_name().and_then(|n| n.to_str()).unwrap_or(img);
                crate::banner::print_info(&format!("  [{}] {}", i + 1, name));
            }

            // Add discovered images to the processing list
            all_image_files.extend(filtered);
        }
    }

    // MASSIVE mode only: forensic images (E01/VMDK/dd...) packed INSIDE a zip
    // are invisible to the filesystem image scan above, and the EVTX zip
    // walker only pulls `.evtx` entries. parse-massive is meant to process
    // EVERYTHING, so here we dig images out of the zips too: find every zip
    // under the evidence dirs, and for the ones that carry image segments,
    // pre-check free space and extract the image set to a temp dir on the
    // SAME volume as the archive (never the system temp, which may be a
    // nearly-full C:). The extracted images then flow through the normal
    // image pipeline; the temp dirs are removed at the end of the run.
    if include_loose_artifacts && !real_dirs.is_empty() {
        let mut zips: Vec<PathBuf> = Vec::new();
        for dir in &real_dirs {
            scan_for_zips(Path::new(dir), &mut zips, 0);
        }
        for zip in &zips {
            let zip_name = Path::new(zip).file_name().and_then(|n| n.to_str()).unwrap_or("");
            match extract_images_from_zip(Path::new(zip), &mut zip_img_temps) {
                Ok(imgs) if !imgs.is_empty() => {
                    crate::banner::print_phase_result(&format!(
                        "{} forensic image(s) recovered from archive {}", imgs.len(), zip_name
                    ));
                    all_image_files.extend(imgs);
                }
                Ok(_) => {}
                Err(e) => {
                    crate::banner::print_warning(&format!("Archive {}: {}", zip_name, e));
                }
            }
        }
    }

    let total_images = all_image_files.len();

    // Extract from image files — use image name as temp subdirectory
    let mut linux_log_dirs: Vec<String> = Vec::new();
    let mut task_dirs: Vec<(String, String, Vec<String>)> = Vec::new(); // (dir, hostname, every name the machine goes by)
    let mut ntuser_dirs: Vec<(String, String)> = Vec::new(); // (dir, hostname)

    let mut images_processed = 0;
    let mut images_skipped = 0;
    // Track skip reason per image so the analyst can see at a glance *why*
    // N-M images were skipped when processing 100+ images. Keys are short
    // category labels, values are counts.
    let mut skip_breakdown: std::collections::BTreeMap<&'static str, usize> =
        std::collections::BTreeMap::new();

    // each image to its temp dir and its outcome, one after another, or
    // several at a time with their banner lines held back and printed in
    // order as each turn comes; the bookkeeping after, in the images' order,
    // the same whatever the count
    let medium = crate::threads::medium_of_paths(&all_image_files);
    // The images go in batches: each batch is extracted (its images at once,
    // as the controller allows), its EVTX read into the Windows half's rows
    // on disk, and its EVTX deleted before the next batch is extracted, so
    // the temporary disk holds the EVTX of one batch, not of every image (the
    // UAL databases, the scheduled tasks and the hives stay: they are read at
    // the end, all together, as before). The rows are read in the order one
    // read of every image gives, so the timeline is the same.
    let mut win_pass: Option<crate::parse::WinPass> = None;
    // a mounted volume's folders (given before the images) are read first, as they always were
    if !extracted_dirs.is_empty() {
        win_pass.get_or_insert_with(crate::parse::WinPass::new).read(&[], &extracted_dirs);
    }
    let batch = image_batch();
    let mut outcomes: Vec<ImageOutcome> = Vec::new();
    for (b, chunk) in all_image_files.chunks(batch).enumerate() {
        let before = extracted_dirs.len();
        let t_extract = std::time::Instant::now();
        let got = extract_images(chunk, b * batch, total_images, &base_temp, medium);
        crate::space::timing(&format!("batch {} extract", b), t_extract);
        for out in got {
            if let Ok(artifacts) = &out.result {
                if artifacts.evtx_dir.exists() && (fs::read_dir(&artifacts.evtx_dir).map(|mut d| d.next().is_some()).unwrap_or(false) || crate::vfs::walk(&artifacts.evtx_dir, None).iter().any(|(_, is_file)| *is_file)) {
                    extracted_dirs.push(artifacts.evtx_dir.to_string_lossy().to_string());
                }
            }
            outcomes.push(out);
        }
        let new_dirs: Vec<String> = extracted_dirs[before..].to_vec();
        if !new_dirs.is_empty() {
            // the hosts' names come from their EVTX: read them before the EVTX go
            for o in &outcomes[outcomes.len() - chunk.len().min(outcomes.len())..] {
                if let Ok(a) = &o.result {
                    let _ = names_of(&a.evtx_dir);
                }
            }
            let t_read = std::time::Instant::now();
            win_pass.get_or_insert_with(crate::parse::WinPass::new).read(&[], &new_dirs);
            crate::space::timing(&format!("batch {} read", b), t_read);
            let t_del = std::time::Instant::now();
            for d in &new_dirs {
                delete_evtx_under(Path::new(d));
            }
            crate::space::timing(&format!("batch {} delete", b), t_del);
        }
    }

    for out in outcomes {
        match out.result {
            Ok(artifacts) => {
                images_processed += 1;
                if let Some(linux_dir) = artifacts.linux_logs_dir {
                    linux_log_dirs.push(linux_dir.to_string_lossy().to_string());
                }
                // every name the machine goes by in its logs, the latest last
                // (read while the batch's EVTX were still there)
                let names = names_of(&artifacts.evtx_dir);
                let hostname = names.last().cloned().unwrap_or_default();
                if let Some(tdir) = artifacts.tasks_dir {
                    task_dirs.push((tdir.to_string_lossy().to_string(), hostname.clone(), names.clone()));
                }
                if let Some(ndir) = artifacts.ntuser_dir {
                    ntuser_dirs.push((ndir.to_string_lossy().to_string(), hostname));
                }
            }
            Err(msg) => {
                images_skipped += 1;
                *skip_breakdown.entry(skip_category(&msg)).or_insert(0) += 1;
            }
        }
    }

    // what the images gave (their EVTX folders): Windows evidence for sure;
    // the folders added next may hold none (a folder of Linux packages)
    let image_dirs = extracted_dirs.len();
    // Add real directories for loose EVTX/log files (only in massive mode)
    if include_loose_artifacts {
        for d in &real_dirs {
            extracted_dirs.push(d.clone());
        }
    }

    // A triage of a Windows host, as a folder, a zip or a tarball, holds more
    // than its event logs: the UAL databases, the scheduled tasks and the
    // users' NTUSER.DAT (MountPoints2). An image gave all of them; a triage
    // gave its EVTX (and its UAL when it was a folder). What a zip or a
    // tarball holds of them is taken out to the temporary folder, and every
    // Windows tree found (a folder with Windows\System32 in it) gives its
    // tasks and its hives like an image does.
    if include_loose_artifacts {
        let mut trees: Vec<String> = real_dirs.clone();
        // the zip each folder of extras came out of: its logs name the machine
        let mut zip_of: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut k = 0usize;
        for root in &real_dirs {
            for entry in walkdir::WalkDir::new(root).into_iter().filter_map(Result::ok) {
                if !entry.file_type().is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let lower = name.to_lowercase();
                let (taken, kind, dest) = if crate::parse_linux::is_tar_archive(&lower) {
                    let dest = base_temp.join(format!("{}_{}", k, name)).join("tar_extracted");
                    (crate::parse_linux::windows_artifacts_of_tar(entry.path(), &dest), "tarball", dest)
                } else if lower.ends_with(".zip") {
                    let dest = base_temp.join(format!("{}_{}", k, name)).join("zip_extracted");
                    (windows_extras_of_zip(entry.path(), &dest), "zip", dest)
                } else {
                    continue;
                };
                if taken > 0 {
                    if kind == "tarball" {
                        crate::banner::print_info(&format!("  {}: {} Windows artefact file(s) inside the tarball, read too", name, taken));
                    } else if is_debug_mode() {
                        eprintln!("[DEBUG] {}: {} file(s) of UAL, scheduled tasks or NTUSER.DAT taken out of the zip", name, taken);
                    }
                    let d = dest.to_string_lossy().to_string();
                    extracted_dirs.push(d.clone());
                    trees.push(d);
                    if kind == "zip" {
                        zip_of.push((dest.clone(), entry.path().to_path_buf()));
                    }
                    k += 1;
                }
            }
        }
        for (n, tree) in windows_trees(&trees).into_iter().enumerate() {
            let mut names = names_of(&tree.join("Windows").join("System32").join("winevt"));
            if names.is_empty() {
                // out of a zip: the event logs stayed in the zip
                if let Some((dest, zip)) = zip_of.iter().find(|(dest, _)| tree.starts_with(dest)) {
                    let inside = tree.strip_prefix(dest).map(|p| p.to_string_lossy().replace('\\', "/").to_lowercase()).unwrap_or_default();
                    names = names_from_zip(zip, &inside, &base_temp.join(format!("n{}_names", n)));
                }
            }
            let hostname = names.last().cloned().unwrap_or_else(|| tree_name(&tree));
            if let Some(tasks) = child_ci(&tree, &["Windows", "System32", "Tasks"]) {
                if names.is_empty() {
                    // a task registered by an account of the machine itself is
                    // no arrival from another one, and which is which is told
                    // by the machine's name: without it every local task would
                    // be a row
                    crate::banner::print_info(&format!("  Scheduled tasks under {} are not read: no Security.evtx or System.evtx beside them names the machine", tree.display()));
                } else {
                    task_dirs.push((tasks.to_string_lossy().to_string(), hostname.clone(), names.clone()));
                }
            }
            if let Some(users) = child_ci(&tree, &["Users"]) {
                // laid out as an image's hives are, so its rows are named the same way
                let out = base_temp.join(format!("t{}_{}", n, one_component(&hostname))).join("ntuser_extracted").join("partition_0");
                if copy_ntuser_hives(&users, &out) > 0 {
                    ntuser_dirs.push((out.to_string_lossy().to_string(), hostname));
                }
            }
        }
    }

    // Parse Scheduled Tasks for remote activity (silent — only shows if found)
    let mut all_task_events = Vec::new();
    if !task_dirs.is_empty() {
        for (tdir, hostname, names) in &task_dirs {
            let dirs_vec = vec![tdir.clone()];
            let events = crate::parse_tasks::parse_scheduled_tasks(&dirs_vec, hostname, names);
            all_task_events.extend(events);
        }
    }

    // Parse MountPoints2 from NTUSER.DAT files. NOTE: we no longer print
    // the count here — it is now passed to parse_events_ex as a separate
    // parameter and printed inside the [1/3] phase alongside the EVTX and
    // Scheduled Task counters, so the analyst sees one coherent discovery
    // summary instead of counters leaking out before the phase header.
    let mut all_mountpoint_events = Vec::new();
    if !ntuser_dirs.is_empty() {
        for (ndir, hostname) in &ntuser_dirs {
            let events = crate::parse_mountpoints::parse_mountpoints(Path::new(ndir), hostname);
            all_mountpoint_events.extend(events);
        }
    }

    // Emit per-image skip breakdown before the parse phases so the analyst
    // can see *why* N-M of the N listed images produced no artifacts.
    // Only worth printing when there was a non-trivial number of images.
    if total_images > 1 && (images_processed + images_skipped) > 0 {
        crate::banner::print_info("");
        crate::banner::print_info(&format!(
            "  Image summary: {} processed, {} skipped (of {} total)",
            images_processed, images_skipped, total_images
        ));
        if !skip_breakdown.is_empty() {
            for (reason, n) in &skip_breakdown {
                crate::banner::print_info(&format!("    - {}: {}", reason, n));
            }
        }
    }

    // MASSIVE mode: the Linux evidence lying loose in the case folder (a UAC
    // tarball, a tar of /etc and /var/log, an auth.log copied out by hand).
    // The images' Linux logs were found above; these never pass through an
    // image, and the Windows walk below reads only EVTX and UAL.
    let (loose_linux_archives, loose_linux_logs) = if include_loose_artifacts {
        crate::parse_linux::find_loose_linux_evidence(&real_dirs)
    } else {
        (Vec::new(), Vec::new())
    };
    if include_loose_artifacts {
        // archives of a kind masstin does not open: said, not passed by
        let unopened = crate::parse_linux::find_unopened_archives(&real_dirs);
        if !unopened.is_empty() {
            let names: Vec<String> = unopened.iter().take(8).map(|p| Path::new(p).file_name().and_then(|n| n.to_str()).unwrap_or(p).to_string()).collect();
            crate::banner::print_warning(&format!(
                "{} archive(s) of a kind masstin does not open (7z, rar, tar.xz, tar.bz2, tar.zst, cab): nothing inside them is read. Unpack them and give the folder. {}{}",
                unopened.len(),
                names.join(", "),
                if unopened.len() > names.len() { format!(" and {} more", unopened.len() - names.len()) } else { String::new() }
            ));
        }
    }
    if !loose_linux_archives.is_empty() || !loose_linux_logs.is_empty() {
        crate::banner::print_phase_result(&format!(
            "Linux evidence found: {} archive(s), {} log file(s)",
            loose_linux_archives.len(),
            loose_linux_logs.len()
        ));
        for a in &loose_linux_archives {
            let name = Path::new(a).file_name().and_then(|n| n.to_str()).unwrap_or(a);
            crate::banner::print_info(&format!("  {}", name));
        }
    }

    if extracted_dirs.is_empty()
        && linux_log_dirs.is_empty()
        && loose_linux_archives.is_empty()
        && loose_linux_logs.is_empty()
        && all_task_events.is_empty()
        && all_mountpoint_events.is_empty()
    {
        eprintln!("[ERROR] No artifacts extracted from any source.");
        return;
    }

    // Phase 2+3: Parse extracted directories and generate output CSV
    let empty_files: Vec<String> = vec![];
    let has_linux = !linux_log_dirs.is_empty() || !loose_linux_archives.is_empty() || !loose_linux_logs.is_empty();
    let has_windows = !extracted_dirs.is_empty();
    // With Linux evidence, the Windows half runs only when there is Windows
    // evidence to read: a folder of Linux packages ran it anyway, and the
    // window and the console showed its three phases, "0 EVTX artifacts" and
    // a summary of 0 events while the Linux packages were being read. The
    // Linux half still goes through the merge, which writes the timeline as
    // it always did (one copy of each row).
    let windows_present = has_windows
        && (image_dirs > 0
            || !all_task_events.is_empty()
            || !all_mountpoint_events.is_empty()
            || has_windows_artifacts(&extracted_dirs[image_dirs..]));

    if has_windows && has_linux {
        // Both OS types found — parse each separately, then merge into one CSV
        let win_tmp = base_temp.join("_windows_output.csv");
        let linux_tmp = base_temp.join("_linux_output.csv");
        let win_tmp_str = win_tmp.to_string_lossy().to_string();
        let linux_tmp_str = linux_tmp.to_string_lossy().to_string();

        // the two halves write to temporary files merged below: their
        // summaries name no output (the merged timeline is the output)
        let was_part = crate::banner::in_parse_part();
        crate::banner::set_parse_part(true);
        if windows_present {
            crate::banner::print_info("Parsing Windows artifacts (EVTX + UAL)...");
            let mut pass = win_pass.take().unwrap_or_else(crate::parse::WinPass::new);
            if extracted_dirs.len() > image_dirs {
                pass.read(&empty_files, &extracted_dirs[image_dirs..]);
            }
            pass.finish(&empty_files, &extracted_dirs, Some(&win_tmp_str), &all_task_events, &all_mountpoint_events);
            all_task_events.clear();
            all_mountpoint_events.clear();
        }

        crate::banner::print_info("Parsing Linux artifacts (auth.log, wtmp, etc.)...");
        // alone, the Linux half shows its own phases and counts (the packages
        // found, the logs, the bar): they are all there is to watch
        crate::parse_linux::parse_linux_with_archives(
            &loose_linux_logs,
            &loose_linux_archives,
            &linux_log_dirs,
            Some(&linux_tmp_str),
            windows_present,
        );
        crate::banner::set_parse_part(was_part);

        // Rewrite log_filename paths before merging
        crate::parse_image_linux::rewrite_log_filenames_linux(&linux_tmp_str);

        // Merge both CSVs into the final output (deduplicated, sorted by time_created)
        let merge_files_list = if windows_present {
            crate::banner::print_info("Merging Windows + Linux timelines...");
            vec![win_tmp_str.clone(), linux_tmp_str.clone()]
        } else {
            crate::banner::print_info("Writing the timeline (one copy of each row)...");
            vec![linux_tmp_str.clone()]
        };
        match crate::merge::merge_files(&merge_files_list, output, None, None, None) {
            Ok(()) => {
                crate::banner::print_phase_result(if windows_present { "Merged Windows + Linux timeline generated" } else { "Timeline generated" });
                // the run's own count: the halves said theirs, not the timeline's.
                // When this pass is itself a part (a carve or custom rules
                // follow and are merged in), the run says its count after
                // that merge: said here, it was short of what the carve added
                if let (Some(out), false) = (output, was_part) {
                    crate::banner::print_timeline_total(out);
                }
            }
            Err(e) => {
                eprintln!("[ERROR] Failed to merge timelines: {}", e);
                // Fallback: don't throw away the Windows CSV just because the
                // Linux side produced nothing (or the merge failed for any
                // other reason). Copy the Windows output to the user's final
                // path so the 100k+ Windows events already parsed survive.
                if let Some(out_path) = output {
                    if std::path::Path::new(&win_tmp_str).exists() {
                        match fs::copy(&win_tmp_str, out_path) {
                            Ok(_) => crate::banner::print_info(
                                "Fallback: Windows-only timeline written (Linux side unavailable)"
                            ),
                            Err(ce) => eprintln!("[ERROR] Fallback copy failed: {}", ce),
                        }
                    }
                }
            }
        }
    } else if has_windows {
        // Windows only — include task + mountpoint events in the same pipeline
        let mut pass = win_pass.take().unwrap_or_else(crate::parse::WinPass::new);
        if extracted_dirs.len() > image_dirs {
            pass.read(&empty_files, &extracted_dirs[image_dirs..]);
        }
        pass.finish(&empty_files, &extracted_dirs, output, &all_task_events, &all_mountpoint_events);
        all_task_events.clear();
        all_mountpoint_events.clear();
    } else {
        // Linux only
        crate::parse_linux::parse_linux_with_archives(
            &loose_linux_logs,
            &loose_linux_archives,
            &linux_log_dirs,
            output,
            false,
        );
        if let Some(out_path) = output {
            crate::parse_image_linux::rewrite_log_filenames_linux(out_path);
        }
    }

    // Append remaining task + mountpoint events (only if they weren't
    // consumed by parse_events_ex because the pipeline went down the
    // Linux-only branch).
    if !all_task_events.is_empty() {
        if let Some(out_path) = output {
            append_logdata_to_csv(out_path, &all_task_events);
        }
    }
    if !all_mountpoint_events.is_empty() {
        if let Some(out_path) = output {
            append_logdata_to_csv(out_path, &all_mountpoint_events);
        }
    }

    // Suggest graph database loading
    if let Some(out_path) = output {
        crate::banner::print_load_hint(out_path);
    }

    // Cleanup temp directories
    // (and what was listed of its images' volumes: crate::vfs)
    crate::vfs::forget(&base_temp);
    let _ = fs::remove_dir_all(&base_temp);
    let _ = fs::remove_dir(&run_temp);
    // Cleanup any temp dirs where images were extracted out of zips (massive mode)
    zip_img_temps.sort();
    zip_img_temps.dedup();
    for t in &zip_img_temps {
        let _ = fs::remove_dir_all(t);
    }
}

/// Images extracted per batch (see parse_image): the threads of the run,
/// two at least and eight at most; `MASSTIN_IMAGE_BATCH` sets it.
fn image_batch() -> usize {
    std::env::var("MASSTIN_IMAGE_BATCH")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or_else(|| crate::threads::workers().clamp(2, 8))
}

/// The names the machine of an image's EVTX folder goes by, read once and
/// kept: the batch's EVTX are deleted after they are read, the names are
/// asked for again afterwards.
fn names_of(evtx_dir: &Path) -> Vec<String> {
    static NAMES: std::sync::Mutex<Vec<(PathBuf, Vec<String>)>> = std::sync::Mutex::new(Vec::new());
    let mut cache = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, n)) = cache.iter().find(|(p, _)| p == evtx_dir) {
        return n.clone();
    }
    let n = extract_hostnames_from_evtx_dir(evtx_dir);
    cache.push((evtx_dir.to_path_buf(), n.clone()));
    n
}

/// The EVTX under an image's folder deleted, once read: they are most of
/// what an image leaves on the temporary disk (with the shadow copies'
/// copies). The rest (UAL databases) stays to be read at the end.
fn delete_evtx_under(dir: &Path) {
    crate::vfs::forget_evtx(dir);
    for e in walkdir::WalkDir::new(dir).into_iter().filter_map(Result::ok) {
        if e.file_type().is_file() && e.path().extension().map_or(false, |x| x.eq_ignore_ascii_case("evtx")) {
            let _ = fs::remove_file(e.path());
        }
    }
}

/// Is there anything for the Windows half in these folders: an EVTX, loose
/// or in a zip the Windows walk opens, or a UAL database? The same discovery
/// the Windows half does, with nothing printed.
pub(crate) fn has_windows_artifacts(dirs: &[String]) -> bool {
    if dirs.is_empty() {
        return false;
    }
    crate::parse::any_evtx_in(dirs) || dirs.iter().any(|d| !crate::parse_ual::find_ual_databases(d).is_empty())
}

/// The names the machine goes by in its own logs: the Computer field of the
/// first and of the last record of Security.evtx (or System.evtx). A machine
/// renamed after its installation has two, and the oldest records keep the
/// old one; the latest name comes last.
fn extract_hostnames_from_evtx_dir(evtx_dir: &Path) -> Vec<String> {
    let candidates = ["Security.evtx", "System.evtx"];
    let mut names: Vec<String> = Vec::new();
    for candidate in &candidates {
        // Search in partition subdirectories
        if let Ok(entries) = fs::read_dir(evtx_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let evtx_path = path.join(candidate);
                    if crate::vfs::exists(&evtx_path) {
                        for n in read_hostnames_from_evtx(&evtx_path) {
                            // the latest name seen ends up last
                            names.retain(|x| !x.eq_ignore_ascii_case(&n));
                            names.push(n);
                        }
                    }
                }
            }
        }
        if !names.is_empty() { break; }
    }
    names
}

fn computer_of(xml: &str) -> Option<String> {
    let start = xml.find("<Computer>")? + "<Computer>".len();
    let end = xml[start..].find("</Computer>")?;
    let hostname = xml[start..start + end].trim().to_string();
    if hostname.is_empty() { None } else { Some(hostname) }
}

/// The Computer field of the first record of an EVTX file and of its last
/// one (first, then last, when they differ). The file is read through, a
/// chunk at a time, and never held: the first record is the first one
/// rendered, the last one comes from the last chunk that holds any, looked
/// for among the last chunks kept as the file goes by.
fn read_hostnames_from_evtx(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let open = || crate::vfs::open(path).ok().and_then(|f| evtx::EvtxParser::from_read_seek(f).ok());

    // first record
    let Some(mut parser) = open() else { return out };
    for record in parser.records() {
        if let Ok(r) = record {
            if let Some(h) = computer_of(&r.data) { out.push(h); break; }
        }
    }
    drop(parser);

    // last record: the last chunk that holds any
    let last_of = |mut chunks: Vec<evtx::EvtxChunkData>| -> Option<String> {
        let settings = std::sync::Arc::new(evtx::ParserSettings::default());
        let mut last: Option<String> = None;
        while let Some(mut chunk_data) = chunks.pop() {
            if let Ok(mut chunk) = chunk_data.parse(settings.clone()) {
                for rec in chunk.iter() {
                    if let Ok(rec) = rec {
                        if let Ok(r) = rec.into_xml() {
                            if let Some(h) = computer_of(&r.data) { last = Some(h); }
                        }
                    }
                }
            }
            if last.is_some() { break; }
        }
        last
    };
    let mut last: Option<String> = None;
    let mut passed_by = false;
    if let Some(mut parser) = open() {
        let mut tail: std::collections::VecDeque<evtx::EvtxChunkData> = std::collections::VecDeque::new();
        for c in parser.chunks().flatten() {
            if tail.len() == LAST_CHUNKS_KEPT {
                tail.pop_front();
                passed_by = true;
            }
            tail.push_back(c);
        }
        last = last_of(tail.into());
    }
    // none of the last chunks kept holds a record with a name: every chunk then
    if last.is_none() && passed_by {
        if let Some(mut parser) = open() {
            last = last_of(parser.chunks().flatten().collect());
        }
    }
    if let Some(h) = last {
        if !out.iter().any(|x| x.eq_ignore_ascii_case(&h)) { out.push(h); }
    }
    out
}

/// The chunks of the end of an EVTX kept to find its last record (64 KiB each).
const LAST_CHUNKS_KEPT: usize = 64;

/// Extract the most common computer name from an existing CSV (dst_computer column).
fn extract_computer_from_csv(csv_path: &str) -> Option<String> {
    let content = fs::read_to_string(csv_path).ok()?;
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (i, line) in content.lines().enumerate() {
        if i == 0 { continue; } // skip header
        let fields: Vec<&str> = line.splitn(3, ',').collect();
        if fields.len() >= 2 && !fields[1].is_empty() {
            *counts.entry(fields[1].to_string()).or_insert(0) += 1;
        }
        if i > 100 { break; } // sample first 100 lines
    }
    counts.into_iter().max_by_key(|(_, c)| *c).map(|(name, _)| name.trim_start_matches('\\').to_string())
}

/// Append LogData events to an existing CSV file.
fn append_logdata_to_csv(csv_path: &str, events: &[crate::parse::LogData]) {
    // the same line the writer makes (quoted, with the tail), the source
    // named by the image rather than the temp folder
    let rows: Vec<crate::parse::LogData> = events
        .iter()
        .map(|e| {
            let mut e = e.clone();
            e.filename = crate::parse::display_source(&e.filename);
            e
        })
        .collect();
    if let Err(err) = crate::csv_out::append_rows(csv_path, &rows) {
        eprintln!("[ERROR] Cannot append to {}: {}", csv_path, err);
    }
}

// -----------------------------------------------------------------------------
//  Drive letter detection and volume enumeration
// -----------------------------------------------------------------------------

/// Recursively scan a directory for forensic image files.
fn scan_for_images(dir: &Path, extensions: &[&str], results: &mut Vec<String>, depth: usize, spinner: &indicatif::ProgressBar, dirs_scanned: &mut usize) {
    if depth > 10 { return; }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    *dirs_scanned += 1;
    spinner.set_message(format!("{} dirs scanned, {} images found", dirs_scanned, results.len()));
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with('$') || name.starts_with('.') || name == "System Volume Information" {
                continue;
            }
            scan_for_images(&path, extensions, results, depth + 1, spinner, dirs_scanned);
        } else if path.is_file() {
            let by_name = path.extension().and_then(|e| e.to_str()).map_or(false, |ext| extensions.iter().any(|x| x.eq_ignore_ascii_case(ext)));
            // a disk image whose name says nothing is known by its content
            if by_name || crate::image_kind::by_content(&path) {
                results.push(path.to_string_lossy().to_string());
                spinner.set_message(format!("{} dirs scanned, {} images found", dirs_scanned, results.len()));
            }
        }
    }
}

// -----------------------------------------------------------------------------
//  parse-massive: forensic images nested inside zip archives
// -----------------------------------------------------------------------------

/// Name of the per-archive temp subdir where images get extracted. Also skipped
/// by the zip walker so an extraction is never re-scanned.
const MASSIVE_IMG_TMP: &str = ".masstin_massive_img";

/// Recursively collect `.zip` files under a directory (parse-massive).
fn scan_for_zips(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 10 { return; }
    // a ZIP given as a file of its own
    if dir.is_file() {
        if dir.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("zip")).unwrap_or(false) {
            out.push(dir.to_path_buf());
        }
        return;
    }
    let entries = match fs::read_dir(dir) { Ok(e) => e, Err(_) => return };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == MASSIVE_IMG_TMP || name.starts_with('$') || name == "System Volume Information" {
                continue;
            }
            scan_for_zips(&p, out, depth + 1);
        } else if p.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("zip")).unwrap_or(false) {
            out.push(p);
        }
    }
}

/// An EWF segment extension: `e01`..`e99` / `ex01`. (Post-`e99` `eaa` rollover
/// is rare in practice and not matched; those cases should be extracted on disk.)
fn is_ewf_segment_ext(ext: &str) -> bool {
    let b = ext.as_bytes();
    (b.len() == 3 && b[0] == b'e' && b[1].is_ascii_digit() && b[2].is_ascii_alphanumeric())
        || (b.len() == 4 && b[0] == b'e' && b[1] == b'x' && b[2].is_ascii_alphanumeric() && b[3].is_ascii_alphanumeric())
}

/// Does a zip entry name look like a forensic image file or image segment?
fn entry_is_image(name: &str) -> bool {
    let fname = name.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(name);
    let ext = match fname.rsplit_once('.') { Some((_, e)) => e.to_ascii_lowercase(), None => return false };
    matches!(ext.as_str(), "e01" | "ex01" | "vmdk" | "vhd" | "vhdx" | "qcow2" | "qcow" | "dd" | "raw" | "img")
        || is_ewf_segment_ext(&ext)
        || (ext.len() == 3 && ext.bytes().all(|b| b.is_ascii_digit())) // split raw .001/.002/...
}

/// Is this extracted file the FIRST segment of an image (the one to feed the
/// pipeline)? Mirrors the dedup rules of the filesystem image scan: keep `.E01`
/// / vmdk descriptor / `.001`, skip secondary EWF segments, vmdk extents and
/// split-raw continuations.
pub(crate) fn is_first_image_segment(p: &Path) -> bool {
    let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let lower = fname.to_lowercase();
    if lower.ends_with(".e01") || lower.ends_with(".ex01") { return true; }
    if let Some((_, ext)) = lower.rsplit_once('.') {
        if is_ewf_segment_ext(ext) { return false; } // .e02.. / .ex02..
    }
    if lower.ends_with(".vmdk") {
        let stem = &lower[..lower.len() - 5];
        if stem.ends_with("-flat") || stem.ends_with("-ctk") { return false; }
        if let Some(pos) = stem.rfind("-s") {
            let a = &stem[pos + 2..];
            if !a.is_empty() && a.chars().all(|c| c.is_ascii_digit()) { return false; }
        }
        if let Some(pos) = stem.rfind("-0") {
            let a = &stem[pos + 1..];
            if a.len() >= 6 && a[..6].chars().all(|c| c.is_ascii_digit()) { return false; }
        }
        return true;
    }
    if lower.ends_with(".dd") || lower.ends_with(".raw") || lower.ends_with(".img") || lower.ends_with(".001") {
        return true;
    }
    // Hyper-V / Azure disks: one file each (a differencing .avhdx is not one)
    if lower.ends_with(".vhd") || lower.ends_with(".vhdx") {
        return true;
    }
    // QEMU disks: one file each (an overlay reads its backing file by itself)
    if lower.ends_with(".qcow2") || lower.ends_with(".qcow") {
        return true;
    }
    // split-raw secondary piece (.002, .003, ...)
    if let Some((_, ext)) = lower.rsplit_once('.') {
        if ext.len() == 3 && ext != "001" && ext.bytes().all(|b| b.is_ascii_digit()) { return false; }
    }
    // a name that says nothing (a cloud snapshot, a renamed copy): its content
    crate::image_kind::by_content(p)
}

/// Free bytes available to the caller on the volume containing `path`
/// (the directory must exist). `None` when it cannot be determined.
#[cfg(windows)]
fn free_space_bytes(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lpDirectoryName: *const u16,
            lpFreeBytesAvailableToCaller: *mut u64,
            lpTotalNumberOfBytes: *mut u64,
            lpTotalNumberOfFreeBytes: *mut u64,
        ) -> i32;
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut avail: u64 = 0;
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, std::ptr::null_mut(), std::ptr::null_mut()) };
    if ok != 0 { Some(avail) } else { None }
}

#[cfg(not(windows))]
fn free_space_bytes(_path: &Path) -> Option<u64> { None }

/// Extract every forensic-image entry (and all its segments) out of a zip into
/// a temp dir on the SAME volume as the archive, after checking there is room.
/// Returns the first-segment image paths to feed the pipeline. The temp base is
/// pushed onto `temps` for cleanup. `Err` means the whole archive was skipped
/// (unreadable, or not enough free space) — nothing is left half-written beyond
/// best effort.
fn extract_images_from_zip(zip_path: &Path, temps: &mut Vec<PathBuf>) -> Result<Vec<String>, String> {
    let file = File::open(zip_path).map_err(|e| format!("cannot open ({})", e))?;
    let mut archive = ::zip::ZipArchive::new(file).map_err(|e| format!("not a readable zip ({})", e))?;

    // Which entries are images, and how much uncompressed space they need.
    let mut img_idx: Vec<usize> = Vec::new();
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        if let Ok(e) = archive.by_index(i) {
            if e.is_file() && entry_is_image(e.name()) {
                img_idx.push(i);
                total += e.size();
            }
        }
    }
    if img_idx.is_empty() {
        return Ok(Vec::new());
    }

    let tmp_base = zip_path.parent().unwrap_or(Path::new(".")).join(MASSIVE_IMG_TMP);
    let dest = tmp_base.join(zip_path.file_stem().and_then(|s| s.to_str()).unwrap_or("archive"));
    fs::create_dir_all(&dest).map_err(|e| format!("cannot create temp dir ({})", e))?;
    temps.push(tmp_base);

    // Pre-flight: need the uncompressed total plus a 5% margin.
    let need = total + total / 20;
    if let Some(free) = free_space_bytes(&dest) {
        if free < need {
            return Err(format!(
                "skipped — extracting {} image file(s) needs ~{:.1} GB but only {:.1} GB free on this drive",
                img_idx.len(),
                need as f64 / 1_073_741_824.0,
                free as f64 / 1_073_741_824.0
            ));
        }
    }

    crate::banner::print_info(&format!(
        "  Extracting {} image file(s) (~{:.1} GB) from {} to a temp dir on the same drive...",
        img_idx.len(),
        total as f64 / 1_073_741_824.0,
        zip_path.file_name().and_then(|n| n.to_str()).unwrap_or("")
    ));

    let mut extracted: Vec<PathBuf> = Vec::new();
    for &i in &img_idx {
        let mut e = archive.by_index(i).map_err(|er| format!("read entry ({})", er))?;
        let rel = e
            .enclosed_name()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from(e.name().rsplit(|c| c == '/' || c == '\\').next().unwrap_or("image")));
        let out_path = dest.join(&rel);
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut out_file = crate::space::create(&out_path).map_err(|er| format!("create {} ({})", out_path.display(), er))?;
        std::io::copy(&mut e, &mut out_file).map_err(|er| format!("extract {} ({})", out_path.display(), er))?;
        extracted.push(out_path);
    }

    // Feed only the first segment of each image set to the pipeline; EWF/VMDK
    // sibling segments are discovered on disk (they sit next to it).
    let firsts: Vec<String> = extracted
        .iter()
        .filter(|p| is_first_image_segment(p))
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    Ok(firsts)
}

/// Describe partition types found in an image (for error messages when no NTFS, ext4 or XFS is found)
fn describe_partitions<R: Read + Seek>(reader: &mut R, _image_size: u64) -> String {
    let mut types = Vec::new();
    if reader.seek(SeekFrom::Start(0)).is_err() { return String::new(); }
    let mut mbr_buf = [0u8; 512];
    if reader.read_exact(&mut mbr_buf).is_err() || mbr_buf[510] != 0x55 || mbr_buf[511] != 0xAA {
        return String::new();
    }
    let part0_type = mbr_buf[446 + 4];
    if part0_type == 0xEE {
        // Try to read GPT partition types
        if reader.seek(SeekFrom::Start(512)).is_ok() {
            let mut gpt_header = [0u8; 92];
            if reader.read_exact(&mut gpt_header).is_ok() && &gpt_header[0..8] == b"EFI PART" {
                let entry_start_lba = u64::from_le_bytes(gpt_header[72..80].try_into().unwrap());
                let entry_count = u32::from_le_bytes(gpt_header[80..84].try_into().unwrap());
                let entry_size = u32::from_le_bytes(gpt_header[84..88].try_into().unwrap());
                let mut gpt_types = Vec::new();
                for i in 0..entry_count.min(16) {
                    let off = entry_start_lba * 512 + (i as u64 * entry_size as u64);
                    if reader.seek(SeekFrom::Start(off)).is_err() { break; }
                    let mut entry = vec![0u8; entry_size as usize];
                    if reader.read_exact(&mut entry).is_err() { break; }
                    let guid: [u8; 16] = entry[0..16].try_into().unwrap();
                    if guid == [0u8; 16] { continue; }
                    let name = match guid {
                        [0x28, 0x73, 0x2A, 0xC1, ..] => "EFI System",
                        [0x16, 0xE3, 0xC9, 0xE3, ..] => "MS Reserved",
                        [0xA2, 0xA0, 0xD0, 0xEB, ..] => "Basic Data (NTFS/FAT)",
                        [0xAA, 0xC8, 0x08, 0x58, ..] => "LDM Metadata",
                        [0xAF, 0x3D, 0xC6, 0x0F, ..] => "Linux filesystem",
                        [0x79, 0xD3, 0xD6, 0xE6, ..] => "Linux LVM",
                        [0x0F, 0xC6, 0x3D, 0xAF, ..] => "Linux filesystem",
                        _ => "Unknown GPT type",
                    };
                    gpt_types.push(name.to_string());
                }
                if gpt_types.is_empty() {
                    types.push("GPT disk (no partitions)".to_string());
                } else {
                    types.push(format!("GPT: {}", gpt_types.join(", ")));
                }
            } else {
                types.push("GPT disk (header unreadable)".to_string());
            }
        } else {
            types.push("GPT disk".to_string());
        }
    } else {
        for i in 0..4 {
            let entry_offset = 446 + i * 16;
            let part_type = mbr_buf[entry_offset + 4];
            if part_type != 0 {
                let name = match part_type {
                    0x01 | 0x04 | 0x06 | 0x0B | 0x0C | 0x0E => "FAT",
                    0x05 | 0x0F | 0x85 => "Extended",
                    0x07 => "NTFS/exFAT",
                    0x0A => "OS/2 Boot",
                    0x11 | 0x14 | 0x16 | 0x1B | 0x1C | 0x1E => "Hidden FAT",
                    0x27 => "Recovery",
                    0x42 => "Dynamic/LDM",
                    0x82 => "Linux swap",
                    0x83 => "Linux",
                    0x8E => "Linux LVM",
                    0xA5 => "FreeBSD",
                    0xEE => "GPT protective",
                    0xFD => "Linux RAID",
                    _ => "Unknown",
                };
                types.push(format!("MBR type 0x{:02X} ({})", part_type, name));
            }
        }
    }
    types.join(", ")
}

/// Check if a string is a Windows drive letter (e.g. "D:", "D:\", "E:")
pub(crate) fn is_drive_letter(s: &str) -> bool {
    let trimmed = s.trim_end_matches(&['\\', '/'][..]);
    trimmed.len() == 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
}

/// Enumerate all NTFS volumes on the system (Windows only)
fn enumerate_ntfs_volumes() -> Vec<String> {
    let mut volumes = Vec::new();

    #[cfg(windows)]
    {
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let root = format!("{}\\", drive);
            let root_wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();

            extern "system" {
                fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
            }

            let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
            // DRIVE_FIXED = 3, DRIVE_REMOVABLE = 2, DRIVE_REMOTE = 4
            if drive_type == 3 || drive_type == 2 {
                // Check if we can open it and if it's NTFS
                let device = format!("\\\\.\\{}", drive);
                if let Ok(fh) = File::open(&device) {
                    let size = get_device_size_ioctl(&fh);
                    if size > 0 {
                        // Try to verify NTFS signature
                        let mut sr = SectorReader::new(fh, 512, size);
                        let mut sig = [0u8; 8];
                        if sr.seek(SeekFrom::Start(3)).is_ok()
                            && sr.read_exact(&mut sig).is_ok()
                            && &sig == NTFS_SIGNATURE
                        {
                            volumes.push(drive);
                        }
                    }
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        // On Linux, check /proc/mounts for NTFS partitions
        if let Ok(content) = fs::read_to_string("/proc/mounts") {
            for line in content.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 && parts[2].contains("ntfs") && parts[0].starts_with("/dev/") {
                    volumes.push(parts[0].to_string());
                }
            }
        }
    }

    volumes
}

// -----------------------------------------------------------------------------
//  Sector-aligned reader for raw device I/O (required on Windows)
// -----------------------------------------------------------------------------

struct SectorReader {
    inner: File,
    sector_size: usize,
    cache: Vec<u8>,
    cache_start: u64,
    cache_len: usize,
    pos: u64,
    size: u64,
}

impl SectorReader {
    fn new(inner: File, sector_size: usize, size: u64) -> Self {
        Self {
            inner,
            sector_size,
            cache: vec![0u8; sector_size * 128], // 64 KB cache
            cache_start: u64::MAX,
            cache_len: 0,
            pos: 0,
            size,
        }
    }

    fn fill_cache(&mut self, offset: u64) -> std::io::Result<()> {
        let aligned = (offset / self.sector_size as u64) * self.sector_size as u64;
        if self.cache_start != u64::MAX
            && aligned >= self.cache_start
            && aligned < self.cache_start + self.cache_len as u64
        {
            return Ok(());
        }
        self.inner.seek(SeekFrom::Start(aligned))?;
        self.cache_len = self.inner.read(&mut self.cache)?;
        self.cache_start = aligned;
        Ok(())
    }
}

impl Read for SectorReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.size > 0 && self.pos >= self.size {
            return Ok(0);
        }
        let mut total = 0;
        while total < buf.len() {
            self.fill_cache(self.pos)?;
            if self.cache_start == u64::MAX || self.cache_len == 0 { break; }
            let offset_in_cache = (self.pos - self.cache_start) as usize;
            if offset_in_cache >= self.cache_len { break; }
            let available = self.cache_len - offset_in_cache;
            let to_copy = (buf.len() - total).min(available);
            buf[total..total + to_copy]
                .copy_from_slice(&self.cache[offset_in_cache..offset_in_cache + to_copy]);
            self.pos += to_copy as u64;
            total += to_copy;
        }
        Ok(total)
    }
}

impl Seek for SectorReader {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(n) => n,
            SeekFrom::End(n) => {
                if self.size > 0 {
                    (self.size as i64 + n) as u64
                } else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported, "cannot seek from end: device size unknown"));
                }
            }
            SeekFrom::Current(n) => (self.pos as i64 + n) as u64,
        };
        Ok(self.pos)
    }
}

#[cfg(windows)]
fn get_device_size_ioctl(file: &File) -> u64 {
    use std::os::windows::io::AsRawHandle;
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007405C;
    extern "system" {
        fn DeviceIoControl(
            hDevice: isize, dwIoControlCode: u32,
            lpInBuffer: *const u8, nInBufferSize: u32,
            lpOutBuffer: *mut u8, nOutBufferSize: u32,
            lpBytesReturned: *mut u32, lpOverlapped: *const u8,
        ) -> i32;
    }
    let mut length: i64 = 0;
    let mut returned: u32 = 0;
    let result = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as isize, IOCTL_DISK_GET_LENGTH_INFO,
            std::ptr::null(), 0,
            &mut length as *mut i64 as *mut u8, std::mem::size_of::<i64>() as u32,
            &mut returned, std::ptr::null(),
        )
    };
    if result != 0 && length > 0 { length as u64 } else { 0 }
}

#[cfg(not(windows))]
fn get_device_size_ioctl(_file: &File) -> u64 { 0 }

// -----------------------------------------------------------------------------
//  Extract EVTX from a mounted volume (live + VSS)
// -----------------------------------------------------------------------------

/// Extract EVTX only from VSS stores on a mounted volume (raw I/O).
/// Returns the output directory if any EVTX were found, None if no VSS or no EVTX.
fn extract_vss_only_from_volume(drive: &str, temp_dir: &Path) -> Result<Option<PathBuf>, String> {
    let device_path = if drive.starts_with("\\\\.\\") {
        drive.to_string()
    } else {
        format!("\\\\.\\{}", drive)
    };

    let fh = File::open(&device_path)
        .map_err(|e| format!("Cannot open volume {} — are you running as Administrator? ({})", device_path, e))?;

    let size = get_device_size_ioctl(&fh);
    if size == 0 {
        return Err(format!("Cannot read volume size for {}. Run as Administrator.", device_path));
    }

    crate::banner::print_info(&format!("    Volume size: {:.2} GB", size as f64 / 1_073_741_824.0));

    let mut reader = BufReader::new(SectorReader::new(fh, 512, size));

    if !verify_ntfs_signature(&mut reader, 0) {
        return Ok(None);
    }

    let evtx_output_dir = temp_dir.join("vss_extracted");
    let _ = fs::create_dir_all(&evtx_output_dir);
    let mut total_evtx = 0;

    match VssVolume::new(&mut reader) {
        Ok(vss) if vss.store_count() > 0 => {
            crate::banner::print_phase_result(&format!(
                "    {} VSS store(s) detected!", vss.store_count()
            ));

            for s in 0..vss.store_count() {
                if let Ok(info) = vss.store_info(s) {
                    crate::banner::print_info(&format!(
                        "    VSS store {}: created {}", s, info.creation_time_utc()
                    ));
                }
                if let Ok((blocks, bytes)) = vss.store_delta_size(&mut reader, s) {
                    crate::banner::print_info(&format!(
                        "      {} changed blocks ({:.1} MB delta)", blocks, bytes as f64 / 1_048_576.0
                    ));
                }

                crate::banner::print_info(&format!("    Extracting EVTX from VSS store {}...", s));
                match vss.store_reader(&mut reader, s) {
                    Ok(mut store_reader) => {
                        match extract_evtx_from_vss_store(&mut store_reader, &evtx_output_dir, 0, s, None) {
                            Ok(count) => {
                                total_evtx += count;
                                crate::banner::print_info(&format!(
                                    "      {} EVTX files extracted from VSS store {}", count, s
                                ));
                            }
                            Err(e) => {
                                if is_debug_mode() {
                                    eprintln!("[DEBUG] VSS store {} error: {}", s, e);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if is_debug_mode() {
                            eprintln!("[DEBUG] Cannot open VSS store {}: {}", s, e);
                        }
                    }
                }
            }
        }
        Ok(_) => {
            crate::banner::print_info("    No Volume Shadow Copy stores found");
        }
        Err(_) => {
            crate::banner::print_info("    No Volume Shadow Copy stores found");
        }
    }

    if total_evtx > 0 {
        Ok(Some(evtx_output_dir))
    } else {
        Ok(None)
    }
}

fn extract_evtx_from_volume(drive: &str, temp_dir: &Path) -> Result<PathBuf, String> {
    let device_path = if drive.starts_with("\\\\.\\") {
        drive.to_string()
    } else {
        format!("\\\\.\\{}", drive)
    };

    crate::banner::print_info(&format!("Opening raw volume: {}", device_path));

    let fh = File::open(&device_path)
        .map_err(|e| format!("Cannot open volume {} — are you running as Administrator? ({})", device_path, e))?;

    let size = get_device_size_ioctl(&fh);
    if size == 0 {
        return Err(format!("Cannot read volume size for {}. Run as Administrator.", device_path));
    }

    crate::banner::print_info(&format!("Volume size: {:.2} GB", size as f64 / 1_073_741_824.0));

    let mut reader = BufReader::new(SectorReader::new(fh, 512, size));

    // Verify NTFS
    if !verify_ntfs_signature(&mut reader, 0) {
        return Err(format!("Volume {} is not NTFS", drive));
    }

    crate::banner::print_info("NTFS filesystem confirmed");

    let evtx_output_dir = temp_dir.join("evtx_extracted");
    let _ = fs::create_dir_all(&evtx_output_dir);
    let mut total_evtx = 0;

    // 1. Extract EVTX from live volume (offset 0 = start of partition)
    crate::banner::print_info("Extracting EVTX from live volume...");
    match extract_evtx_from_ntfs_partition(&mut reader, 0, &evtx_output_dir, 0) {
        Ok(count) => {
            total_evtx += count;
            crate::banner::print_phase_result(&format!("{} EVTX files extracted from live volume", count));
        }
        Err(e) => {
            crate::banner::print_info(&format!("Warning: could not extract from live volume: {}", e));
        }
    }

    // 1b. Extract UAL databases from live volume
    let ual_dir = evtx_output_dir.join("partition_0").join("Sum");
    match extract_files_from_ntfs_path(&mut reader, 0, UAL_SUM_PATH, "mdb", &ual_dir) {
        Ok(count) if count > 0 => {
            crate::banner::print_info(&format!("  {} UAL database files extracted from live volume", count));
        }
        _ => {}
    }

    // 2. Check for VSS stores and extract from each
    crate::banner::print_info("Checking for Volume Shadow Copy stores...");
    match VssVolume::new(&mut reader) {
        Ok(vss) if vss.store_count() > 0 => {
            crate::banner::print_phase_result(&format!(
                "{} VSS store(s) detected!", vss.store_count()
            ));

            for s in 0..vss.store_count() {
                if let Ok(info) = vss.store_info(s) {
                    crate::banner::print_info(&format!(
                        "  VSS store {}: created {}", s, info.creation_time_utc()
                    ));
                }
                if let Ok((blocks, bytes)) = vss.store_delta_size(&mut reader, s) {
                    crate::banner::print_info(&format!(
                        "    {} changed blocks ({:.1} MB delta)", blocks, bytes as f64 / 1_048_576.0
                    ));
                }

                crate::banner::print_info(&format!("  Extracting EVTX from VSS store {}...", s));
                match vss.store_reader(&mut reader, s) {
                    Ok(mut store_reader) => {
                        match extract_evtx_from_vss_store(&mut store_reader, &evtx_output_dir, 0, s, None) {
                            Ok(count) => {
                                total_evtx += count;
                                crate::banner::print_info(&format!(
                                    "    {} EVTX files extracted from VSS store {}", count, s
                                ));
                            }
                            Err(e) => {
                                if is_debug_mode() {
                                    eprintln!("[DEBUG] VSS store {} error: {}", s, e);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if is_debug_mode() {
                            eprintln!("[DEBUG] Cannot open VSS store {}: {}", s, e);
                        }
                    }
                }
            }
        }
        Ok(_) => {
            crate::banner::print_info("No Volume Shadow Copy stores found on this volume");
        }
        Err(_) => {
            crate::banner::print_info("No Volume Shadow Copy stores found on this volume");
        }
    }

    if total_evtx == 0 {
        return Err(format!("No EVTX files found on volume {}", drive));
    }

    crate::banner::print_phase_result(&format!("{} EVTX files extracted total from volume {}", total_evtx, drive));
    Ok(evtx_output_dir)
}

/// Extract EVTX from an E01 image
/// A reader that counts what it reads: the controller of the images read
/// at once measures the rate coming off the images through it.
struct Counting<R>(R);

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(buf)?;
        crate::threads::note_read(n as u64);
        Ok(n)
    }
}

impl<R: Seek> Seek for Counting<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.0.seek(pos)
    }
}

fn extract_evtx_from_image_ewf(image_path: &str, temp_dir: &Path) -> Result<ExtractedArtifacts, String> {
    let reader = ewf::EwfReader::open(image_path)
        .map_err(|e| format!("Cannot open E01: {}", e))?;

    let image_size = reader.total_size();
    if is_debug_mode() {
        eprintln!("[DEBUG] Image size: {:.2} GB", image_size as f64 / 1_073_741_824.0);
    }

    let mut buf_reader = BufReader::new(Counting(reader));
    extract_evtx_from_seekable(&mut buf_reader, image_size, temp_dir)
}

/// Extract EVTX from a VMDK image
fn extract_evtx_from_image_vmdk(image_path: &str, temp_dir: &Path) -> Result<ExtractedArtifacts, String> {
    let reader = crate::vmdk::VmdkReader::open(image_path)
        .map_err(|e| format!("Cannot open VMDK: {}", e))?;

    let image_size = reader.total_size();
    if is_debug_mode() {
        eprintln!("[DEBUG] Image size: {:.2} GB", image_size as f64 / 1_073_741_824.0);
    }

    let mut buf_reader = BufReader::new(Counting(reader));
    extract_evtx_from_seekable(&mut buf_reader, image_size, temp_dir)
}

/// Extract EVTX from a VHD (fixed or dynamic), a VHDX (fixed or dynamic) or a QCOW2
fn extract_evtx_from_image_vhd(image_path: &str, temp_dir: &Path) -> Result<ExtractedArtifacts, String> {
    let (reader, image_size) = crate::vhd::open_virtual_disk(image_path)
        .map_err(|e| format!("Cannot open virtual disk: {}", e))?;
    if is_debug_mode() {
        eprintln!("[DEBUG] Image size: {:.2} GB", image_size as f64 / 1_073_741_824.0);
    }
    let mut buf_reader = BufReader::new(Counting(reader));
    extract_evtx_from_seekable(&mut buf_reader, image_size, temp_dir)
}

/// Extract EVTX from a raw/dd image
fn extract_evtx_from_image_raw(image_path: &str, temp_dir: &Path) -> Result<ExtractedArtifacts, String> {
    let file = crate::raw_split::RawImage::open(image_path)
        .map_err(|e| format!("Cannot open raw image: {}", e))?;

    let image_size = file.len();
    if file.segments() > 1 {
        crate::banner::print_info(&format!("    A raw image in {} segments, read as one", file.segments()));
    }

    if is_debug_mode() {
        eprintln!("[DEBUG] Image size: {:.2} GB", image_size as f64 / 1_073_741_824.0);
    }

    let mut buf_reader = BufReader::new(Counting(file));
    extract_evtx_from_seekable(&mut buf_reader, image_size, temp_dir)
}

/// Core logic: find all partitions (NTFS, ext4, XFS) and extract forensic artifacts
fn extract_evtx_from_seekable<R: Read + Seek + 'static>(
    reader: &mut R,
    image_size: u64,
    temp_dir: &Path,
) -> Result<ExtractedArtifacts, String> {
    if image_size == 0 {
        return Err("Empty image (0 bytes) — VMFS thin disk data not available".to_string());
    }

    // Find NTFS partition offsets
    let ntfs_partitions = find_ntfs_partitions(reader, image_size).unwrap_or_default();
    // Find the Linux volumes (ext4, XFS) with what each one is in
    let linux_partitions = crate::parse_image_linux::find_linux_partitions_public(reader, image_size).unwrap_or_default();
    let linux_summary = |parts: &mut Vec<String>| {
        for kind in [crate::parse_image_linux::LinuxFs::Ext4, crate::parse_image_linux::LinuxFs::Xfs] {
            let n = linux_partitions.iter().filter(|(_, k)| *k == kind).count();
            if n > 0 { parts.push(format!("{} {}", n, kind.label())); }
        }
    };

    // LVM partitions: their logical volumes are looked at after the plain ones
    let lvm_partitions = crate::parse_image_linux::find_lvm_partitions_public(reader);

    if ntfs_partitions.is_empty() && linux_partitions.is_empty() && lvm_partitions.is_empty() {
        // Try to report what partition types exist for debugging
        let part_info = describe_partitions(reader, image_size);
        if part_info.is_empty() {
            return Err("No partitions found (no MBR/GPT detected)".to_string());
        }
        return Err(format!("No NTFS or Linux (ext4, XFS) found. Detected: {}", part_info));
    }

    let partitions = &ntfs_partitions;

    // Check for BitLocker-encrypted partitions
    let mut bitlocker_count = 0;
    for partition_offset in partitions.iter() {
        if verify_bitlocker_signature(reader, *partition_offset) {
            bitlocker_count += 1;
        }
    }
    // Also check partitions that weren't detected as NTFS (BitLocker replaces the NTFS signature)
    // For GPT Basic Data partitions, some may have been added without NTFS signature verification
    // so we already cover those above

    let evtx_output_dir = temp_dir.join("evtx_extracted");
    let _ = fs::create_dir_all(&evtx_output_dir);
    let mut total_evtx = 0;
    let tasks_dir = temp_dir.join("tasks_extracted");
    let mut total_tasks = 0;
    let mut total_ual = 0;
    let mut total_vss = 0;
    let ntuser_dir = temp_dir.join("ntuser_extracted");
    let mut total_ntuser = 0;

    for (i, partition_offset) in partitions.iter().enumerate() {
        // Skip BitLocker-encrypted partitions — content is not readable without recovery key
        if verify_bitlocker_signature(reader, *partition_offset) {
            crate::banner::print_warning(&format!(
                "  Partition {} at offset {:#x}: BitLocker encrypted — cannot extract artifacts without recovery key",
                i + 1, partition_offset
            ));
            continue;
        }
        if is_debug_mode() {
            eprintln!("[DEBUG] Partition {} at offset {:#x} ({:.2} GB)",
                i + 1, partition_offset, *partition_offset as f64 / 1_073_741_824.0);
        }

        // Extract EVTX from the live (current) volume
        match extract_evtx_from_ntfs_partition(reader, *partition_offset, &evtx_output_dir, i) {
            Ok(count) => {
                total_evtx += count;
            }
            Err(e) => {
                if is_debug_mode() {
                    eprintln!("[DEBUG] Partition {} error: {}", i + 1, e);
                }
            }
        }

        // Extract UAL databases from live volume
        let ual_dir = evtx_output_dir.join(format!("partition_{}", i)).join("Sum");
        if let Ok(count) = extract_files_from_ntfs_path(reader, *partition_offset, UAL_SUM_PATH, "mdb", &ual_dir) {
            total_ual += count;
        }

        // Extract Scheduled Task XML files from live volume
        let tasks_part_dir = tasks_dir.join(format!("partition_{}", i));
        if let Ok(count) = extract_all_files_from_ntfs_path(reader, *partition_offset, SCHTASKS_PATH, &tasks_part_dir) {
            total_tasks += count;
        }

        // Extract NTUSER.DAT from each user profile for MountPoints2 analysis
        let ntuser_part_dir = ntuser_dir.join(format!("partition_{}", i));
        if let Ok(count) = extract_ntuser_dat_files(reader, *partition_offset, &ntuser_part_dir) {
            total_ntuser += count;
        }

        // Check for Volume Shadow Copies (VSS) and extract EVTX from each
        let mut offset_reader = OffsetReader::new(reader, *partition_offset);
        match VssVolume::new(&mut offset_reader) {
            Ok(vss) if vss.store_count() > 0 => {
                for s in 0..vss.store_count() {
                    total_vss += 1;
                    if is_debug_mode() {
                        if let Ok((blocks, bytes)) = vss.store_delta_size(&mut offset_reader, s) {
                            eprintln!("[DEBUG] VSS store {}: {} changed blocks ({:.1} MB delta)",
                                s, blocks, bytes as f64 / 1_048_576.0);
                        }
                    }

                    match vss.store_reader(&mut offset_reader, s) {
                        Ok(mut store_reader) => {
                            match extract_evtx_from_vss_store(&mut store_reader, &evtx_output_dir, i, s, Some(*partition_offset)) {
                                Ok(count) => {
                                    total_evtx += count;
                                }
                                Err(e) => {
                                    if is_debug_mode() {
                                        eprintln!("[DEBUG] VSS store {} error: {}", s, e);
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            if is_debug_mode() {
                                eprintln!("[DEBUG] Cannot open VSS store {}: {}", s, e);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // Compact summary line
    let mut parts = Vec::new();
    if bitlocker_count > 0 {
        let readable_ntfs = ntfs_partitions.len() - bitlocker_count;
        if readable_ntfs > 0 {
            parts.push(format!("{} NTFS", readable_ntfs));
        }
        parts.push(format!("{} BitLocker", bitlocker_count));
    } else {
        parts.push(format!("{} NTFS", ntfs_partitions.len()));
    }
    if total_vss > 0 { parts.push(format!("{} VSS", total_vss)); }
    linux_summary(&mut parts);
    if !lvm_partitions.is_empty() { parts.push(format!("{} LVM", lvm_partitions.len())); }
    crate::banner::print_info(&format!("  Partitions: {}", parts.join(", ")));

    let mut artifact_parts = Vec::new();
    if total_evtx > 0 { artifact_parts.push(format!("{} EVTX", total_evtx)); }
    if total_ual > 0 { artifact_parts.push(format!("{} UAL", total_ual)); }
    if total_tasks > 0 { artifact_parts.push(format!("{} Tasks", total_tasks)); }
    if total_ntuser > 0 { artifact_parts.push(format!("{} NTUSER.DAT", total_ntuser)); }
    if !artifact_parts.is_empty() {
        crate::banner::print_info(&format!("  Extracted: {}", artifact_parts.join(" + ")));
    }

    // Now process the Linux volumes (ext4, XFS)
    let mut total_linux_logs = 0;
    let linux_logs_dir = temp_dir.join("linux_logs_extracted");

    for (i, (partition_offset, kind)) in linux_partitions.iter().enumerate() {
        if is_debug_mode() {
            eprintln!("[DEBUG] {} partition {} at offset {:#x} ({:.2} GB)",
                kind.label(), i + 1, partition_offset, *partition_offset as f64 / 1_073_741_824.0);
        }

        match crate::parse_image_linux::extract_linux_logs_from_partition(reader, *partition_offset, *kind, &linux_logs_dir, i) {
            Ok(count) if count > 0 => {
                total_linux_logs += count;
                crate::banner::print_info(&format!("  {} Linux log files extracted from {} partition {}", count, kind.label(), i));
            }
            Ok(_) => {
                crate::banner::print_info(&format!("  {} partition {}: no log files found (auth.log, wtmp, etc.)", kind.label(), i));
            }
            Err(e) => {
                crate::banner::print_info(&format!("  {} partition {}: {}", kind.label(), i, e));
            }
        }
    }

    for (li, lvm_offset) in lvm_partitions.iter().enumerate() {
        if is_debug_mode() {
            eprintln!("[DEBUG] LVM partition {} at offset {:#x}", li, lvm_offset);
        }
        let n = crate::parse_image_linux::extract_linux_logs_from_lvm(reader, *lvm_offset, li, &linux_logs_dir);
        if n > 0 {
            total_linux_logs += n;
            crate::banner::print_info(&format!("  {} Linux log files extracted from the logical volumes of LVM partition {}", n, li));
        }
    }

    if total_linux_logs > 0 {
        crate::banner::print_phase_result(&format!("{} Linux log files extracted total", total_linux_logs));
    }

    if total_evtx == 0 && total_linux_logs == 0 && total_tasks == 0 && total_ntuser == 0 {
        let mut found = Vec::new();
        if bitlocker_count > 0 { found.push(format!("{} BitLocker-encrypted", bitlocker_count)); }
        let readable_ntfs = ntfs_partitions.len() - bitlocker_count;
        if readable_ntfs > 0 { found.push(format!("{} NTFS", readable_ntfs)); }
        linux_summary(&mut found);
        if !lvm_partitions.is_empty() { found.push(format!("{} LVM", lvm_partitions.len())); }
        if found.is_empty() {
            return Err("No NTFS or Linux partitions found".to_string());
        }
        if bitlocker_count > 0 && readable_ntfs == 0 && linux_partitions.is_empty() && lvm_partitions.is_empty() {
            return Err(format!("All NTFS partitions are BitLocker-encrypted — recovery key required to extract artifacts"));
        }
        return Err(format!("Partitions found ({}) but no forensic artifacts inside", found.join(", ")));
    }

    Ok(ExtractedArtifacts {
        evtx_dir: evtx_output_dir,
        linux_logs_dir: if total_linux_logs > 0 { Some(linux_logs_dir) } else { None },
        tasks_dir: if total_tasks > 0 { Some(tasks_dir) } else { None },
        ntuser_dir: if total_ntuser > 0 { Some(ntuser_dir) } else { None },
    })
}

/// GPT partition type GUID for Microsoft Basic Data (includes NTFS)
const GPT_BASIC_DATA_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
    0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

/// Find NTFS partition offsets by scanning MBR, GPT, and common offsets.
fn find_ntfs_partitions<R: Read + Seek>(
    reader: &mut R,
    image_size: u64,
) -> Result<Vec<u64>, String> {
    let mut partitions = Vec::new();

    reader.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut mbr_buf = [0u8; 512];
    if reader.read_exact(&mut mbr_buf).is_ok() && mbr_buf[510] == 0x55 && mbr_buf[511] == 0xAA {
        // Check if this is a protective MBR (GPT disk)
        let part0_type = mbr_buf[446 + 4];

        if part0_type == 0xEE {
            // GPT disk — parse GPT header and partition entries
            if is_debug_mode() {
                eprintln!("[DEBUG] GPT protective MBR detected");
            }

            // GPT header at LBA 1: byte 512, or 4096 on a disk with 4096-byte
            // sectors (4Kn), where every LBA of the table counts 4096 bytes
            let sector = crate::partitions::gpt_sector_size(reader).unwrap_or(512);
            reader.seek(SeekFrom::Start(sector)).map_err(|e| e.to_string())?;
            let mut gpt_header = [0u8; 92];
            if reader.read_exact(&mut gpt_header).is_ok() {
                // Verify "EFI PART" signature
                if &gpt_header[0..8] == b"EFI PART" {
                    let entry_start_lba = u64::from_le_bytes(gpt_header[72..80].try_into().unwrap());
                    let entry_count = u32::from_le_bytes(gpt_header[80..84].try_into().unwrap());
                    let entry_size = u32::from_le_bytes(gpt_header[84..88].try_into().unwrap());

                    if is_debug_mode() {
                        eprintln!("[DEBUG] GPT: {} entries, {} bytes each, starting at LBA {}",
                            entry_count, entry_size, entry_start_lba);
                    }

                    // a partition entry is 128 bytes or more (UEFI); a
                    // header saying less is damaged, and reading its
                    // "entries" would read fields that are not there
                    if !(128..=4096).contains(&entry_size) {
                        return Err(format!("GPT header damaged: partition entries of {} bytes", entry_size));
                    }
                    let entries_offset = entry_start_lba.saturating_mul(sector);
                    for i in 0..entry_count.min(128) {
                        let entry_offset = entries_offset + (i as u64 * entry_size as u64);
                        reader.seek(SeekFrom::Start(entry_offset)).map_err(|e| e.to_string())?;
                        let mut entry = vec![0u8; entry_size as usize];
                        if reader.read_exact(&mut entry).is_err() {
                            continue;
                        }

                        // Check partition type GUID (first 16 bytes)
                        let type_guid: [u8; 16] = entry[0..16].try_into().unwrap();
                        if type_guid == [0u8; 16] {
                            continue; // empty entry
                        }

                        let first_lba = u64::from_le_bytes(entry[32..40].try_into().unwrap());
                        let partition_byte_offset = first_lba.saturating_mul(sector);

                        // For Basic Data GUID, try NTFS even if signature check fails
                        // (some partition tools don't write the NTFS boot sector signature at offset 3)
                        if type_guid == GPT_BASIC_DATA_GUID {
                            if is_debug_mode() {
                                let has_ntfs = verify_ntfs_signature(reader, partition_byte_offset);
                                let has_bitlocker = verify_bitlocker_signature(reader, partition_byte_offset);
                                let sig_info = if has_bitlocker { "BitLocker" } else if has_ntfs { "NTFS" } else { "unknown" };
                                eprintln!("[DEBUG] GPT partition {} at LBA {} (offset {:#x}) — Basic Data, sig: {}",
                                    i, first_lba, partition_byte_offset, sig_info);
                            }
                            partitions.push(partition_byte_offset);
                        } else if verify_ntfs_signature(reader, partition_byte_offset) {
                            if is_debug_mode() {
                                eprintln!("[DEBUG] GPT partition {} at LBA {} (offset {:#x}) — NTFS confirmed by signature",
                                    i, first_lba, partition_byte_offset);
                            }
                            partitions.push(partition_byte_offset);
                        }
                    }
                }
            }
        } else {
            // Standard MBR — parse 4 primary partition entries
            for i in 0..4 {
                let entry_offset = 446 + i * 16;
                let part_type = mbr_buf[entry_offset + 4];
                let lba_start = u32::from_le_bytes([
                    mbr_buf[entry_offset + 8],
                    mbr_buf[entry_offset + 9],
                    mbr_buf[entry_offset + 10],
                    mbr_buf[entry_offset + 11],
                ]);

                if part_type == 0x07 && lba_start > 0 {
                    // (an MBR does not say its sector size: the one that
                    // puts a volume at the LBA is the disk's)
                    for sector in crate::partitions::SECTOR_SIZES {
                        let offset = lba_start as u64 * sector;
                        // Add if NTFS or BitLocker (BitLocker replaces NTFS signature but keeps partition type 0x07)
                        if verify_ntfs_signature(reader, offset) || verify_bitlocker_signature(reader, offset) {
                            partitions.push(offset);
                            break;
                        }
                    }
                }
            }
            // the logical partitions inside an extended one
            for (part_type, lba) in crate::partitions::mbr_logical_partitions(reader, &mbr_buf, 512) {
                let offset = lba * 512;
                if part_type == 0x07 && (verify_ntfs_signature(reader, offset) || verify_bitlocker_signature(reader, offset)) {
                    if is_debug_mode() {
                        eprintln!("[DEBUG] logical partition at LBA {} (offset {:#x}) -- NTFS", lba, offset);
                    }
                    partitions.push(offset);
                }
            }
        }
    }

    // Fallback: check if the image starts with NTFS or BitLocker directly (partition image)
    if partitions.is_empty() {
        if verify_ntfs_signature(reader, 0) || verify_bitlocker_signature(reader, 0) {
            partitions.push(0);
        }
    }

    Ok(partitions)
}

/// Check if an NTFS boot sector signature exists at the given offset
fn verify_ntfs_signature<R: Read + Seek>(reader: &mut R, offset: u64) -> bool {
    if reader.seek(SeekFrom::Start(offset + 3)).is_err() {
        return false;
    }
    let mut sig = [0u8; 8];
    if reader.read_exact(&mut sig).is_err() {
        return false;
    }
    &sig == NTFS_SIGNATURE
}

/// Check if a volume boot record contains the BitLocker signature (-FVE-FS-) at offset 3
fn verify_bitlocker_signature<R: Read + Seek>(reader: &mut R, offset: u64) -> bool {
    if reader.seek(SeekFrom::Start(offset + 3)).is_err() {
        return false;
    }
    let mut sig = [0u8; 8];
    if reader.read_exact(&mut sig).is_err() {
        return false;
    }
    &sig == BITLOCKER_SIGNATURE
}

/// Extract EVTX files from an NTFS partition at the given offset
/// Whether an entry of an archive (its path lower-cased, with forward
/// slashes) is one of the things a Windows triage holds beyond its event
/// logs: a UAL database, a scheduled task, a user's NTUSER.DAT or its logs.
pub(crate) fn is_windows_extra(lower: &str) -> bool {
    if lower.ends_with('/') {
        return false;
    }
    if lower.ends_with(".mdb") && lower.contains("logfiles/sum/") {
        return true;
    }
    if lower.contains("windows/system32/tasks/") {
        return true;
    }
    let base = lower.rsplit('/').next().unwrap_or(lower);
    matches!(base, "ntuser.dat" | "ntuser.dat.log1" | "ntuser.dat.log2" | "ntuser.dat.log") && lower.contains("users/")
}

/// The UAL databases, scheduled tasks and NTUSER.DAT of a zip, written
/// under `dest` with their paths (the EVTX of a zip are read from the zip
/// itself). Returns how many files were taken.
fn windows_extras_of_zip(zip_path: &Path, dest: &Path) -> usize {
    let Ok(file) = File::open(zip_path) else { return 0 };
    let Ok(mut archive) = zip::ZipArchive::new(file) else { return 0 };
    let mut taken = 0usize;
    for i in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(i) else { continue };
        if entry.is_dir() || !is_windows_extra(&entry.name().replace('\\', "/").to_lowercase()) {
            continue;
        }
        // (a path that would leave `dest` is not taken)
        let Some(rel) = entry.enclosed_name().map(|p| p.to_path_buf()) else { continue };
        let out = dest.join(rel);
        if let Some(parent) = out.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = crate::space::make_room(dest, entry.size()) {
            crate::space::left_out(&format!("{} -> {}", zip_path.display(), entry.name()), &e.to_string());
            continue;
        }
        let Ok(mut w) = crate::space::create(&out) else { continue };
        if std::io::copy(&mut entry, &mut w).is_ok() {
            taken += 1;
        }
    }
    taken
}

/// The names the machine of a zip's Windows tree goes by, from its
/// System.evtx (smaller) or its Security.evtx, taken out to `scratch` for
/// the reading and deleted. `inside` is the tree's path in the zip (lower
/// case, forward slashes; empty for the root).
fn names_from_zip(zip_path: &Path, inside: &str, scratch: &Path) -> Vec<String> {
    let Ok(file) = File::open(zip_path) else { return Vec::new() };
    let Ok(mut archive) = zip::ZipArchive::new(file) else { return Vec::new() };
    let prefix = if inside.is_empty() { String::new() } else { format!("{}/", inside.trim_matches('/')) };
    let logs = scratch.join("Logs");
    for wanted in ["system.evtx", "security.evtx"] {
        let target = format!("{}windows/system32/winevt/logs/{}", prefix, wanted);
        for i in 0..archive.len() {
            let Ok(mut entry) = archive.by_index(i) else { continue };
            if entry.name().replace('\\', "/").to_lowercase() != target {
                continue;
            }
            let _ = fs::create_dir_all(&logs);
            if crate::space::make_room(&logs, entry.size()).is_err() {
                break;
            }
            let out = logs.join(if wanted == "system.evtx" { "System.evtx" } else { "Security.evtx" });
            let ok = crate::space::create(&out).ok().map_or(false, |mut w| std::io::copy(&mut entry, &mut w).is_ok());
            let names = if ok { extract_hostnames_from_evtx_dir(scratch) } else { Vec::new() };
            let _ = fs::remove_dir_all(scratch);
            if !names.is_empty() {
                return names;
            }
            break;
        }
    }
    Vec::new()
}

/// The folder under `dir` reached by `names`, each matched in any case.
fn child_ci(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    let mut at = dir.to_path_buf();
    for name in names {
        let next = fs::read_dir(&at).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name) && e.path().is_dir())?;
        at = next.path();
    }
    Some(at)
}

/// The Windows trees under `dirs`: every folder that holds
/// `Windows\System32` (the `C` of a KAPE triage, the root of a volume, a
/// triage unpacked), found up to fourteen folders deep.
fn windows_trees(dirs: &[String]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for root in dirs {
        let mut it = walkdir::WalkDir::new(root).max_depth(14).into_iter();
        while let Some(entry) = it.next() {
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy();
            if name.eq_ignore_ascii_case("Windows") && child_ci(entry.path(), &["System32"]).is_some() {
                if let Some(tree) = entry.path().parent() {
                    if !out.iter().any(|t| t == tree) {
                        out.push(tree.to_path_buf());
                    }
                }
                // nothing of another machine lies under a Windows folder
                it.skip_current_dir();
            }
        }
    }
    out
}

/// A name for the machine of a Windows tree whose logs do not say it: the
/// folder's own name, or the one above a drive letter (`dc01-triage\C`).
fn tree_name(tree: &Path) -> String {
    let own = tree.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    if own.chars().count() <= 1 {
        tree.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()).unwrap_or(&own).to_string()
    } else {
        own
    }
}

/// The NTUSER.DAT of each profile under `users`, with its logs, copied to
/// `out` as `<user>_NTUSER.DAT[.LOG1]` (the names the MountPoints2 reader
/// takes). Returns how many hives were copied.
fn copy_ntuser_hives(users: &Path, out: &Path) -> usize {
    let mut n = 0usize;
    let Ok(profiles) = fs::read_dir(users) else { return 0 };
    for profile in profiles.flatten() {
        if !profile.path().is_dir() {
            continue;
        }
        let user = profile.file_name().to_string_lossy().to_string();
        let Ok(files) = fs::read_dir(profile.path()) else { continue };
        for f in files.flatten() {
            let name = f.file_name().to_string_lossy().to_string();
            let suffix = if name.eq_ignore_ascii_case("NTUSER.DAT") { "" }
                else if name.eq_ignore_ascii_case("NTUSER.DAT.LOG1") { ".LOG1" }
                else if name.eq_ignore_ascii_case("NTUSER.DAT.LOG2") { ".LOG2" }
                else if name.eq_ignore_ascii_case("NTUSER.DAT.LOG") { ".LOG" }
                else { continue };
            let size = f.metadata().map(|m| m.len()).unwrap_or(0);
            let _ = fs::create_dir_all(out);
            if crate::space::make_room(out, size).is_err() {
                continue;
            }
            if fs::copy(f.path(), out.join(format!("{}_NTUSER.DAT{}", one_component(&user), suffix))).is_ok() && suffix.is_empty() {
                n += 1;
            }
        }
    }
    n
}

/// The EVTX of a `winevt\Logs` folder and of the folders under it (three
/// deep), each with the name it is saved by. Windows moves a full log to
/// `Logs\Archive` when the log is set to be archived, and some products
/// keep theirs in a folder of their own: an image gave only the files of
/// `Logs` itself, where a triage or a folder gave them all. A log of a
/// subfolder is named `<folder>_<file>` (two folders may hold the same
/// name), and is read by its records' channel like any renamed log.
fn evtx_under<'n, T: Read + Seek>(ntfs: &'n ntfs::Ntfs, logs: ntfs::NtfsFile<'n>, fs: &mut T) -> Vec<(ntfs::NtfsFileReference, String)> {
    let mut found = Vec::new();
    let mut dirs: Vec<(ntfs::NtfsFile<'n>, String, u32)> = vec![(logs, String::new(), 0)];
    while let Some((dir, prefix, depth)) = dirs.pop() {
        let Ok(index) = dir.directory_index(fs) else { continue };
        let mut entries = index.entries();
        let mut unread = 0u32;
        while let Some(entry) = entries.next(fs) {
            let Ok(entry) = entry else { if gives_up(&mut unread) { break } continue };
            let Some(Ok(file_name)) = entry.key() else { continue };
            // the 8.3 alias of a name listed in full
            if file_name.namespace() == ntfs::structured_values::NtfsFileNamespace::Dos {
                continue;
            }
            let name = file_name.name().to_string_lossy().to_string();
            if file_name.is_directory() {
                if depth < 3 && name != "." && name != ".." {
                    if let Ok(sub) = entry.file_reference().to_file(ntfs, fs) {
                        dirs.push((sub, format!("{}{}_", prefix, name), depth + 1));
                    }
                }
                continue;
            }
            if name.to_lowercase().ends_with(".evtx") {
                found.push((entry.file_reference(), format!("{}{}", prefix, name)));
            }
        }
    }
    found
}

fn extract_evtx_from_ntfs_partition<R: Read + Seek>(
    reader: &mut R,
    partition_offset: u64,
    output_dir: &Path,
    partition_index: usize,
) -> Result<usize, String> {
    // Create a partition-offset reader wrapper
    let mut partition_reader = OffsetReader::new(reader, partition_offset);

    // Open NTFS
    let mut ntfs = ntfs::Ntfs::new(&mut partition_reader)
        .map_err(|e| format!("Cannot parse NTFS: {}", e))?;
    ntfs.read_upcase_table(&mut partition_reader)
        .map_err(|e| format!("Cannot read upcase table: {}", e))?;

    // Navigate to Windows\System32\winevt\Logs
    let root_dir = ntfs.root_directory(&mut partition_reader)
        .map_err(|e| format!("Cannot read root directory: {}", e))?;

    let mut current_dir = root_dir;
    for component in EVTX_LOGS_PATH {
        let index = current_dir.directory_index(&mut partition_reader)
            .map_err(|e| format!("Cannot read directory index: {}", e))?;

        let mut found = false;
        let mut entries = index.entries();
        let mut unread = 0u32;
        while let Some(entry) = entries.next(&mut partition_reader) {
            // A single corrupt index record (a damaged INDX, signature zeroed) must not
            // abort the whole path walk: skip the unreadable entry and keep looking for
            // the component in the index's intact records, as the file-collection loops
            // below already do (and as an $MFT reader, which never walks the index, does
            // implicitly). Without this one bad INDX in a large directory like System32
            // loses every EVTX/UAL behind it.
            let entry = match entry { Ok(e) => e, Err(_) => { if gives_up(&mut unread) { break } continue } };
            if let Some(key) = entry.key() {
                let file_name = match key { Ok(f) => f, Err(_) => continue };
                let name = file_name.name().to_string_lossy();
                if name.eq_ignore_ascii_case(component) {
                    let file_ref = entry.file_reference();
                    current_dir = file_ref.to_file(&ntfs, &mut partition_reader)
                        .map_err(|e| format!("Cannot open directory {}: {}", component, e))?;
                    found = true;
                    break;
                }
            }
        }

        if !found {
            return Err(format!("Directory not found: {}", component));
        }
    }

    // We're now in the Logs directory — every .evtx in it and under it
    let mut count = 0;
    let partition_dir = output_dir.join(format!("partition_{}", partition_index));
    let _ = fs::create_dir_all(&partition_dir);

    {
        for (file_ref, name) in evtx_under(&ntfs, current_dir, &mut partition_reader) {
            // Read this EVTX file
            let ntfs_file = match file_ref.to_file(&ntfs, &mut partition_reader) {
                Ok(f) => f,
                Err(_) => continue,
            };

            let data_item = match ntfs_file.data(&mut partition_reader, "") {
                Some(Ok(d)) => d,
                _ => continue,
            };

            let data_attr = match data_item.to_attribute() {
                Ok(a) => a,
                Err(_) => continue,
            };

            let data_value = match data_attr.value(&mut partition_reader) {
                Ok(v) => v,
                Err(_) => continue,
            };

            // Write to output directory
            let output_path = partition_dir.join(one_component(&name));

            // of an image: listed, and read from the image when the Windows
            // half opens it (crate::vfs); nothing is copied
            if let Some(image) = crate::vfs::current_image() {
                let volume = crate::vfs::Volume { image, fs: crate::vfs::VolumeFs::Ntfs, offset: partition_offset, lv: None, vss: None };
                crate::vfs::list(&partition_dir, &volume, &output_path, &file_ref.file_record_number().to_string(), data_value.len(), None);
                count += 1;
                continue;
            }

            // Attach the reader to get a std::io::Read implementation
            let mut attached = data_value.attach(&mut partition_reader);

            let mut output_file = match crate::space::create(&output_path) {
                Ok(f) => f,
                Err(_) => continue,
            };

            let mut buf = [0u8; 65536];
            loop {
                let bytes_read = match attached.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };
                if let Err(e) = output_file.write_all(&buf[..bytes_read]) {
                    extraction_write_failed(&output_path, &e);
                    break;
                }
            }

            count += 1;
            if is_debug_mode() {
                eprintln!("[DEBUG] Extracted: {} ({} bytes)", name, output_path.metadata().map(|m| m.len()).unwrap_or(0));
            }
        }
    }

    Ok(count)
}

/// Extract EVTX files from a VSS store reader (which implements Read+Seek).
fn extract_evtx_from_vss_store<R: Read + Seek>(
    store_reader: &mut R,
    output_dir: &Path,
    partition_index: usize,
    store_index: usize,
    // the partition's place in the image being read, when its EVTX are to be
    // listed and read in place (crate::vfs) instead of copied
    in_image: Option<u64>,
) -> Result<usize, String> {
    let mut ntfs = ntfs::Ntfs::new(store_reader)
        .map_err(|e| format!("Cannot parse NTFS from VSS store: {}", e))?;
    ntfs.read_upcase_table(store_reader)
        .map_err(|e| format!("Cannot read upcase table from VSS: {}", e))?;

    let root_dir = ntfs.root_directory(store_reader)
        .map_err(|e| format!("Cannot read root directory from VSS: {}", e))?;

    // Navigate to Windows\System32\winevt\Logs
    let mut current_dir = root_dir;
    for component in EVTX_LOGS_PATH {
        let index = current_dir.directory_index(store_reader)
            .map_err(|e| format!("Cannot read directory index: {}", e))?;

        let mut found = false;
        let mut entries = index.entries();
        let mut unread = 0u32;
        while let Some(entry) = entries.next(store_reader) {
            // A single corrupt index record (a damaged INDX, signature zeroed) must not
            // abort the whole path walk: skip the unreadable entry and keep looking for
            // the component in the index's intact records, as the file-collection loops
            // below already do (and as an $MFT reader, which never walks the index, does
            // implicitly). Without this one bad INDX in a large directory like System32
            // loses every EVTX/UAL behind it.
            let entry = match entry { Ok(e) => e, Err(_) => { if gives_up(&mut unread) { break } continue } };
            if let Some(key) = entry.key() {
                let file_name = match key { Ok(f) => f, Err(_) => continue };
                let name = file_name.name().to_string_lossy();
                if name.eq_ignore_ascii_case(component) {
                    let file_ref = entry.file_reference();
                    current_dir = file_ref.to_file(&ntfs, store_reader)
                        .map_err(|e| format!("Cannot open directory {}: {}", component, e))?;
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return Err(format!("Directory not found in VSS: {}", component));
        }
    }

    let mut count = 0;
    let vss_dir = output_dir.join(format!("partition_{}_vss_{}", partition_index, store_index));
    let _ = fs::create_dir_all(&vss_dir);

    {
        for (file_ref, name) in evtx_under(&ntfs, current_dir, store_reader) {
            let ntfs_file = match file_ref.to_file(&ntfs, store_reader) { Ok(f) => f, Err(_) => continue };
            let data_item = match ntfs_file.data(store_reader, "") { Some(Ok(d)) => d, _ => continue };
            let data_attr = match data_item.to_attribute() { Ok(a) => a, Err(_) => continue };
            let data_value = match data_attr.value(store_reader) { Ok(v) => v, Err(_) => continue };
            let output_path = vss_dir.join(one_component(&name));
            if let (Some(offset), Some(image)) = (in_image, crate::vfs::current_image()) {
                let volume = crate::vfs::Volume { image, fs: crate::vfs::VolumeFs::Ntfs, offset, lv: None, vss: Some(store_index) };
                crate::vfs::list(&vss_dir, &volume, &output_path, &file_ref.file_record_number().to_string(), data_value.len(), None);
                count += 1;
                continue;
            }
            let mut attached = data_value.attach(store_reader);

            let mut output_file = match crate::space::create(&output_path) { Ok(f) => f, Err(_) => continue };

            let mut buf = [0u8; 65536];
            loop {
                match attached.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Err(e) = output_file.write_all(&buf[..n]) {
                            extraction_write_failed(&output_path, &e);
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            count += 1;
        }
    }

    Ok(count)
}

/// Extract files with a given extension from an NTFS path.
/// Used to extract UAL .mdb files from Windows/System32/LogFiles/Sum.
fn extract_files_from_ntfs_path<R: Read + Seek>(
    reader: &mut R,
    partition_offset: u64,
    path_components: &[&str],
    extension: &str,
    output_dir: &Path,
) -> Result<usize, String> {
    let mut partition_reader = OffsetReader::new(reader, partition_offset);

    let mut ntfs = ntfs::Ntfs::new(&mut partition_reader)
        .map_err(|e| format!("Cannot parse NTFS: {}", e))?;
    ntfs.read_upcase_table(&mut partition_reader)
        .map_err(|e| format!("Cannot read upcase table: {}", e))?;

    let root_dir = ntfs.root_directory(&mut partition_reader)
        .map_err(|e| format!("Cannot read root directory: {}", e))?;

    let mut current_dir = root_dir;
    for component in path_components {
        let index = current_dir.directory_index(&mut partition_reader)
            .map_err(|e| format!("Cannot read directory index: {}", e))?;
        let mut found = false;
        let mut entries = index.entries();
        let mut unread = 0u32;
        while let Some(entry) = entries.next(&mut partition_reader) {
            // A single corrupt index record (a damaged INDX, signature zeroed) must not
            // abort the whole path walk: skip the unreadable entry and keep looking for
            // the component in the index's intact records, as the file-collection loops
            // below already do (and as an $MFT reader, which never walks the index, does
            // implicitly). Without this one bad INDX in a large directory like System32
            // loses every EVTX/UAL behind it.
            let entry = match entry { Ok(e) => e, Err(_) => { if gives_up(&mut unread) { break } continue } };
            if let Some(key) = entry.key() {
                let file_name = match key { Ok(f) => f, Err(_) => continue };
                let name = file_name.name().to_string_lossy();
                if name.eq_ignore_ascii_case(component) {
                    current_dir = entry.file_reference().to_file(&ntfs, &mut partition_reader)
                        .map_err(|e| format!("Cannot open directory {}: {}", component, e))?;
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return Err(format!("Path not found: {}", component));
        }
    }

    let _ = fs::create_dir_all(output_dir);
    let dir_index = current_dir.directory_index(&mut partition_reader)
        .map_err(|e| format!("Cannot read directory: {}", e))?;

    let mut count = 0;
    let mut entries = dir_index.entries();
    let mut unread = 0u32;
    while let Some(entry) = entries.next(&mut partition_reader) {
        let entry = match entry { Ok(e) => e, Err(_) => { if gives_up(&mut unread) { break } continue } };
        if let Some(key) = entry.key() {
            let file_name = match key { Ok(f) => f, Err(_) => continue };
            if file_name.namespace() == ntfs::structured_values::NtfsFileNamespace::Dos { continue; } // the 8.3 alias of a name listed in full
            let name = file_name.name().to_string_lossy().to_string();
            if !name.to_lowercase().ends_with(&format!(".{}", extension)) { continue; }

            let ntfs_file = match entry.file_reference().to_file(&ntfs, &mut partition_reader) {
                Ok(f) => f, Err(_) => continue
            };
            let data_item = match ntfs_file.data(&mut partition_reader, "") {
                Some(Ok(d)) => d, _ => continue
            };
            let data_attr = match data_item.to_attribute() { Ok(a) => a, Err(_) => continue };
            let data_value = match data_attr.value(&mut partition_reader) { Ok(v) => v, Err(_) => continue };
            let mut attached = data_value.attach(&mut partition_reader);

            let output_path = output_dir.join(one_component(&name));
            let mut output_file = match crate::space::create(&output_path) { Ok(f) => f, Err(_) => continue };

            let mut buf = [0u8; 65536];
            loop {
                match attached.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Err(e) = output_file.write_all(&buf[..n]) {
                            extraction_write_failed(&output_path, &e);
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            count += 1;
        }
    }

    Ok(count)
}

/// Extract ALL files (no extension filter) from an NTFS path, recursively.
/// Used to extract Scheduled Task XML files from Windows/System32/Tasks.
fn extract_all_files_from_ntfs_path<R: Read + Seek>(
    reader: &mut R,
    partition_offset: u64,
    path_components: &[&str],
    output_dir: &Path,
) -> Result<usize, String> {
    let mut partition_reader = OffsetReader::new(reader, partition_offset);

    let mut ntfs = ntfs::Ntfs::new(&mut partition_reader)
        .map_err(|e| format!("Cannot parse NTFS: {}", e))?;
    ntfs.read_upcase_table(&mut partition_reader)
        .map_err(|e| format!("Cannot read upcase table: {}", e))?;

    let root_dir = ntfs.root_directory(&mut partition_reader)
        .map_err(|e| format!("Cannot read root directory: {}", e))?;

    // Navigate to the target directory
    let mut current_dir = root_dir;
    for component in path_components {
        let index = current_dir.directory_index(&mut partition_reader)
            .map_err(|e| format!("Cannot read directory index: {}", e))?;
        let mut found = false;
        let mut entries = index.entries();
        let mut unread = 0u32;
        while let Some(entry) = entries.next(&mut partition_reader) {
            // A single corrupt index record (a damaged INDX, signature zeroed) must not
            // abort the whole path walk: skip the unreadable entry and keep looking for
            // the component in the index's intact records, as the file-collection loops
            // below already do (and as an $MFT reader, which never walks the index, does
            // implicitly). Without this one bad INDX in a large directory like System32
            // loses every EVTX/UAL behind it.
            let entry = match entry { Ok(e) => e, Err(_) => { if gives_up(&mut unread) { break } continue } };
            if let Some(key) = entry.key() {
                let file_name = match key { Ok(f) => f, Err(_) => continue };
                let name = file_name.name().to_string_lossy();
                if name.eq_ignore_ascii_case(component) {
                    current_dir = entry.file_reference().to_file(&ntfs, &mut partition_reader)
                        .map_err(|e| format!("Cannot open directory {}: {}", component, e))?;
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return Err(format!("Path not found: {}", component));
        }
    }

    let _ = fs::create_dir_all(output_dir);
    extract_files_recursive(&ntfs, &current_dir, &mut partition_reader, output_dir)
}

/// Recursively extract all files from an NTFS directory.
fn extract_files_recursive<R: Read + Seek>(
    ntfs: &ntfs::Ntfs,
    dir: &ntfs::NtfsFile,
    reader: &mut R,
    output_dir: &Path,
) -> Result<usize, String> {
    let dir_index = dir.directory_index(reader)
        .map_err(|e| format!("Cannot read directory: {}", e))?;

    let mut count = 0;
    let mut subdirs: Vec<(String, ntfs::NtfsFileReference)> = Vec::new();

    let mut entries = dir_index.entries();
    let mut unread = 0u32;
    while let Some(entry) = entries.next(reader) {
        let entry = match entry { Ok(e) => e, Err(_) => { if gives_up(&mut unread) { break } continue } };
        if let Some(key) = entry.key() {
            let file_name = match key { Ok(f) => f, Err(_) => continue };
            if file_name.namespace() == ntfs::structured_values::NtfsFileNamespace::Dos { continue; } // the 8.3 alias of a name listed in full
            let name = file_name.name().to_string_lossy().to_string();

            // Skip . and .. and system files
            if name == "." || name == ".." || name.starts_with('$') { continue; }

            let is_directory = file_name.is_directory();
            if is_directory {
                subdirs.push((name, entry.file_reference()));
            } else {
                // Extract file
                let ntfs_file = match entry.file_reference().to_file(ntfs, reader) {
                    Ok(f) => f, Err(_) => continue
                };
                let data_item = match ntfs_file.data(reader, "") {
                    Some(Ok(d)) => d, _ => continue
                };
                let data_attr = match data_item.to_attribute() { Ok(a) => a, Err(_) => continue };
                let data_value = match data_attr.value(reader) { Ok(v) => v, Err(_) => continue };
                let mut attached = data_value.attach(reader);

                let output_path = output_dir.join(one_component(&name));
                let mut output_file = match crate::space::create(&output_path) { Ok(f) => f, Err(_) => continue };

                let mut buf = [0u8; 65536];
                loop {
                    match attached.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Err(e) = output_file.write_all(&buf[..n]) {
                                extraction_write_failed(&output_path, &e);
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                count += 1;
            }
        }
    }

    // Recurse into subdirectories
    for (name, file_ref) in subdirs {
        let subdir = match file_ref.to_file(ntfs, reader) {
            Ok(f) => f, Err(_) => continue
        };
        let subdir_path = output_dir.join(one_component(&name));
        match extract_files_recursive(ntfs, &subdir, reader, &subdir_path) {
            Ok(c) => count += c,
            Err(_) => {}
        }
    }

    Ok(count)
}

/// Rewrite the log_filename column in the output CSV.
/// Replaces temp paths like ".../partition_0/Security.evtx" with "ImageName.e01:live:Security.evtx"
/// and ".../partition_0_vss_0/Security.evtx" with "ImageName.e01:vss_0:Security.evtx"
/// Rewrite log_filename column: clean temp paths to descriptive format.
/// "...masstin_image_extract/HRServer.e01/evtx_extracted/partition_0_vss_0/Security.evtx"
///   → "HRServer.e01:vss_0:Security.evtx"
/// "...masstin_image_extract/HRServer.e01/evtx_extracted:UAL:Current.mdb"
///   → "HRServer.e01:UAL:Current.mdb"
/// Wrapper that adds a byte offset to all Read/Seek operations.
/// This allows treating a partition within an image as if it were a standalone volume.
struct OffsetReader<'a, R: Read + Seek> {
    inner: &'a mut R,
    offset: u64,
}

impl<'a, R: Read + Seek> OffsetReader<'a, R> {
    fn new(inner: &'a mut R, offset: u64) -> Self {
        Self { inner, offset }
    }
}

impl<'a, R: Read + Seek> Read for OffsetReader<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<'a, R: Read + Seek> Seek for OffsetReader<'a, R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        match pos {
            SeekFrom::Start(p) => {
                let actual = self.inner.seek(SeekFrom::Start(self.offset + p))?;
                Ok(actual - self.offset)
            }
            SeekFrom::Current(p) => {
                let actual = self.inner.seek(SeekFrom::Current(p))?;
                Ok(actual.saturating_sub(self.offset))
            }
            SeekFrom::End(p) => {
                // For partition reader, End is relative to the inner stream's end
                let actual = self.inner.seek(SeekFrom::End(p))?;
                Ok(actual.saturating_sub(self.offset))
            }
        }
    }
}

/// Extract NTUSER.DAT from each user profile in the Users directory.
/// Files are saved as username_NTUSER.DAT in the output directory.
fn extract_ntuser_dat_files<R: Read + Seek>(
    reader: &mut R,
    partition_offset: u64,
    output_dir: &Path,
) -> Result<usize, String> {
    let mut partition_reader = OffsetReader::new(reader, partition_offset);

    let mut ntfs = ntfs::Ntfs::new(&mut partition_reader)
        .map_err(|e| format!("Cannot parse NTFS: {}", e))?;
    ntfs.read_upcase_table(&mut partition_reader)
        .map_err(|e| format!("Cannot read upcase table: {}", e))?;

    let root_dir = ntfs.root_directory(&mut partition_reader)
        .map_err(|e| format!("Cannot read root directory: {}", e))?;

    // Navigate to Users directory
    let users_dir = {
        let index = root_dir.directory_index(&mut partition_reader)
            .map_err(|e| format!("Cannot read root index: {}", e))?;
        let mut found_dir = None;
        let mut entries = index.entries();
        let mut unread = 0u32;
        while let Some(entry) = entries.next(&mut partition_reader) {
            let entry = match entry { Ok(e) => e, Err(_) => { if gives_up(&mut unread) { break } continue } };
            if let Some(key) = entry.key() {
                let file_name = match key { Ok(f) => f, Err(_) => continue };
                if file_name.namespace() == ntfs::structured_values::NtfsFileNamespace::Dos { continue; } // the 8.3 alias of a name listed in full
                let name = file_name.name().to_string_lossy();
                if name.eq_ignore_ascii_case("Users") {
                    found_dir = Some(
                        entry.file_reference().to_file(&ntfs, &mut partition_reader)
                            .map_err(|e| format!("Cannot open Users: {}", e))?
                    );
                    break;
                }
            }
        }
        match found_dir {
            Some(d) => d,
            None => return Err("Users directory not found".to_string()),
        }
    };

    // Iterate user profile directories
    let users_index = users_dir.directory_index(&mut partition_reader)
        .map_err(|e| format!("Cannot read Users directory: {}", e))?;

    let _ = fs::create_dir_all(output_dir);
    let mut count = 0;

    // Skip system profiles
    let skip_profiles = ["Default", "Default User", "Public", "All Users", "desktop.ini"];

    let mut user_entries = users_index.entries();
    let mut unread = 0u32;
    while let Some(entry) = user_entries.next(&mut partition_reader) {
        let entry = match entry { Ok(e) => e, Err(_) => { if gives_up(&mut unread) { break } continue } };
        if let Some(key) = entry.key() {
            let file_name = match key { Ok(f) => f, Err(_) => continue };
            if file_name.namespace() == ntfs::structured_values::NtfsFileNamespace::Dos { continue; } // the 8.3 alias of a name listed in full
            let username = file_name.name().to_string_lossy().to_string();

            // Skip system profiles and special entries
            if username.starts_with('.') || username.starts_with('$') { continue; }
            if skip_profiles.iter().any(|s| s.eq_ignore_ascii_case(&username)) { continue; }

            // Open user profile directory
            let user_dir = match entry.file_reference().to_file(&ntfs, &mut partition_reader) {
                Ok(f) => f,
                Err(_) => continue,
            };

            // Check if this is actually a directory
            let user_index = match user_dir.directory_index(&mut partition_reader) {
                Ok(idx) => idx,
                Err(_) => continue, // Not a directory
            };

            // Look for NTUSER.DAT in this user's profile
            let mut dir_entries = user_index.entries();
            let mut unread = 0u32;
            while let Some(file_entry) = dir_entries.next(&mut partition_reader) {
                let file_entry = match file_entry { Ok(e) => e, Err(_) => { if gives_up(&mut unread) { break } continue } };
                if let Some(fkey) = file_entry.key() {
                    let fname = match fkey { Ok(f) => f, Err(_) => continue };
                    let name = fname.name().to_string_lossy().to_string();

                    // the hive and its transaction logs: a hive copied from a
                    // running system keeps its latest writes in .LOG1 / .LOG2,
                    // and they are replayed only if they sit beside it
                    let suffix = if name.eq_ignore_ascii_case("NTUSER.DAT") { "" }
                        else if name.eq_ignore_ascii_case("NTUSER.DAT.LOG1") { ".LOG1" }
                        else if name.eq_ignore_ascii_case("NTUSER.DAT.LOG2") { ".LOG2" }
                        else if name.eq_ignore_ascii_case("NTUSER.DAT.LOG") { ".LOG" }
                        else { continue };

                    // Extract this file
                    let ntfs_file = match file_entry.file_reference().to_file(&ntfs, &mut partition_reader) {
                        Ok(f) => f, Err(_) => continue
                    };
                    let data_item = match ntfs_file.data(&mut partition_reader, "") {
                        Some(Ok(d)) => d, _ => continue
                    };
                    let data_attr = match data_item.to_attribute() { Ok(a) => a, Err(_) => continue };
                    let data_value = match data_attr.value(&mut partition_reader) { Ok(v) => v, Err(_) => continue };
                    let mut attached = data_value.attach(&mut partition_reader);

                    // Save as username_NTUSER.DAT
                    let output_path = output_dir.join(format!("{}_NTUSER.DAT{}", one_component(&username), suffix));
                    let mut output_file = match crate::space::create(&output_path) { Ok(f) => f, Err(_) => continue };

                    let mut buf = [0u8; 65536];
                    loop {
                        match attached.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if let Err(e) = output_file.write_all(&buf[..n]) {
                                    extraction_write_failed(&output_path, &e);
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }

                    if is_debug_mode() {
                        let size = fs::metadata(&output_path).map(|m| m.len()).unwrap_or(0);
                        eprintln!("[DEBUG] Extracted {}'s NTUSER.DAT{} ({} bytes)", username, suffix, size);
                    }
                    // the logs ride along; only the hive is counted
                    if suffix.is_empty() { count += 1; }
                }
            }
        }
    }

    Ok(count)
}

#[cfg(test)]
mod review_2026_11_tests {
    /// A walk of an index that keeps being handed the same unreadable entry stops.
    #[test]
    fn an_index_walk_gives_up_after_its_share_of_unreadable_entries() {
        let mut unread = 0u32;
        let mut turns = 0u32;
        // what the `ntfs` crate does with an entry whose header is bad: the same error, for ever
        let mut stuck = std::iter::repeat(Err::<u8, ()>(()));
        while let Some(entry) = stuck.next() {
            turns += 1;
            let _entry = match entry { Ok(e) => e, Err(_) => { if super::gives_up(&mut unread) { break } continue } };
        }
        assert_eq!(turns, super::UNREAD_INDEX_ENTRIES + 1);
    }

    use super::*;

    /// A folder of Linux packages has nothing for the Windows half, which
    /// then does not run; an EVTX, loose or in a zip, or a UAL database does.
    #[test]
    fn the_windows_half_runs_only_on_windows_evidence() {
        let base = std::env::temp_dir().join(format!("masstin_winpresent_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let s = |p: &std::path::Path| p.to_string_lossy().to_string();
        let linux = base.join("linux");
        fs::create_dir_all(linux.join("logs")).unwrap();
        fs::write(linux.join("uac-web01-linux-20261119000000.tar.gz"), b"\x1f\x8b not a real tarball").unwrap();
        fs::write(linux.join("logs").join("auth.log"), b"Nov 19 10:00:00 web01 sshd[1]: Accepted password for bob from 10.0.0.5 port 22 ssh2\n").unwrap();
        assert!(!has_windows_artifacts(&[s(&linux)]), "Linux packages and logs only");
        assert!(!has_windows_artifacts(&[]), "no folder");
        let loose = base.join("loose");
        fs::create_dir_all(&loose).unwrap();
        fs::write(loose.join("Security.evtx"), b"ElfFile\0").unwrap();
        assert!(has_windows_artifacts(&[s(&linux), s(&loose)]), "a loose EVTX");
        let zipped = base.join("zipped");
        fs::create_dir_all(&zipped).unwrap();
        {
            let f = fs::File::create(zipped.join("kape-ws01.zip")).unwrap();
            let mut z = zip::ZipWriter::new(f);
            z.start_file("C/Windows/System32/winevt/Logs/Security.evtx", zip::write::FileOptions::default()).unwrap();
            std::io::Write::write_all(&mut z, b"ElfFile\0").unwrap();
            z.finish().unwrap();
        }
        assert!(has_windows_artifacts(&[s(&zipped)]), "an EVTX inside a zip");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_vmdk_part_is_told_by_its_whole_tail() {
        assert_eq!(vmdk_part_of("srv-s001"), Some("srv"));
        assert_eq!(vmdk_part_of("srv-000002"), Some("srv"));
        assert_eq!(vmdk_part_of("my-disk-s012"), Some("my-disk"));
        // disks that only look like one
        for whole in ["web-s1", "host-0123456", "srv-snapshot", "srv", "srv-s00a", "-s001", "srv-00001", "srv-0ééé", "ñandú-0éé", "srv-séé"] {
            assert_eq!(vmdk_part_of(whole), None, "{}", whole);
        }
    }

    #[test]
    fn a_name_from_an_image_stays_one_component() {
        assert_eq!(one_component("Security.evtx"), "Security.evtx");
        assert_eq!(one_component(r"..\..\Windows\evil.evtx"), ".._.._Windows_evil.evtx");
        assert_eq!(one_component("../../etc/x"), ".._.._etc_x");
        assert_eq!(one_component("C:evil"), "C_evil");
        assert_eq!(one_component(".."), "_");
        assert_eq!(one_component(""), "_");
        let base = Path::new("base");
        for n in [r"..\x", "../x", r"C:\x", "..", r"a\..\..\b"] {
            let p = base.join(one_component(n));
            assert_eq!(p.parent(), Some(base), "{}", n);
        }
    }

    /// A GPT header whose entries have no size (a damaged image): refused,
    /// not read past the end of a buffer.
    #[test]
    fn a_damaged_gpt_is_refused_without_a_panic() {
        for entry_size in [0u32, 16, 64, 100_000] {
            let mut disk = vec![0u8; 64 * 512];
            disk[446 + 4] = 0xEE;
            disk[510] = 0x55;
            disk[511] = 0xAA;
            disk[512..520].copy_from_slice(b"EFI PART");
            disk[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
            disk[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
            disk[512 + 84..512 + 88].copy_from_slice(&entry_size.to_le_bytes());
            // an entry that looks used, so the loop would read its fields
            disk[2 * 512] = 0xAB;
            let mut rd = std::io::Cursor::new(disk);
            let r = find_ntfs_partitions(&mut rd, 64 * 512);
            assert!(r.is_err(), "entry size {}: {:?}", entry_size, r.map(|v| v.len()));
        }
    }
}
