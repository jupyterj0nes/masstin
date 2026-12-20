//! `-a view`: the graph viewer, a window of masstin's own.
//!
//! One timeline (or several) is read into memory (`store`), the analyst's
//! filter selects a graph from it (`query`), a force simulation lays it
//! out (`layout`) and `app` draws it the way Neo4j Browser draws a graph:
//! coloured circles with the host name inside, thin edges carrying the
//! account, a details pane for what is selected. Marks (verdict, notes)
//! go straight into the CSV. No server, no browser.

mod app;
mod case;
pub(crate) mod codes;
mod devices;
mod draw;
pub(crate) mod icons;
mod layout;
mod notes;
pub(crate) mod theme;
mod paths;
mod present;
mod query;
mod store;
mod views;

pub struct Options {
    pub files: Vec<String>,
    pub alpha: f64,
    /// open on this host's neighbourhood instead of the findings
    pub focus: Option<String>,
    /// open on exactly these rows, ungrouped (`--rows`)
    pub rows: Option<String>,
    /// open on exactly the events these name, ungrouped (`--event`)
    pub events: Vec<String>,
    pub start: Option<String>,
    pub end: Option<String>,
    /// `glow` (OpenGL) or `software` (the CPU); None: picked by itself, unless
    /// `MASSTIN_VIEW_RENDERER` says
    pub renderer: Option<String>,
    /// the case file (`.masstin`) to open or start; a `.masstin` among the
    /// files is taken as this
    pub case: Option<String>,
    /// open in Timeline mode with these filters on its rows (`--filter`)
    pub filters: Vec<String>,
    /// open in Timeline mode on this row, its detail shown (`--select`)
    pub select: Option<String>,
}

/// What draws the window.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Backend {
    /// OpenGL through eframe: a GPU
    Glow,
    /// the CPU rasteriser, in the window of the `softwin` crate
    Software,
}

/// What draws the window when nothing is asked for: OpenGL, unless this
/// is a remote desktop session or the only display adapter is Windows'
/// basic one (a VM or a server without a GPU driver). There OpenGL is the
/// generic 1.1 driver (too old for the viewer) and Direct3D is WARP, both the
/// CPU emulating a GPU: masstin's own CPU rasteriser draws instead, about seven
/// times quicker than WARP measured over RDP. Linux and macOS keep OpenGL.
fn pick_renderer() -> (Backend, String) {
    #[cfg(windows)]
    {
        if remote_session() {
            return (Backend::Software, "a remote desktop session: no GPU to draw with".to_string());
        }
        let adapters = display_adapters();
        if std::env::var_os("MASSTIN_VIEW_DEBUG").is_some() {
            eprintln!("[view] display adapters: {}", if adapters.is_empty() { "none".to_string() } else { adapters.join(", ") });
        }
        if basic_display_only(&adapters) {
            return (Backend::Software, "no GPU driver, only the basic display adapter".to_string());
        }
    }
    (Backend::Glow, String::new())
}

/// Whether this process runs in a remote desktop session (`SM_REMOTESESSION`).
#[cfg(windows)]
fn remote_session() -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(n: i32) -> i32;
    }
    // SAFETY: a plain Win32 query with a constant argument
    unsafe { GetSystemMetrics(0x1000) != 0 }
}

/// The names of the active display adapters (`EnumDisplayDevicesW`).
#[cfg(windows)]
fn display_adapters() -> Vec<String> {
    #[repr(C)]
    struct DisplayDeviceW {
        cb: u32,
        device_name: [u16; 32],
        device_string: [u16; 128],
        state_flags: u32,
        device_id: [u16; 128],
        device_key: [u16; 128],
    }
    #[link(name = "user32")]
    extern "system" {
        fn EnumDisplayDevicesW(device: *const u16, index: u32, out: *mut DisplayDeviceW, flags: u32) -> i32;
    }
    const DISPLAY_DEVICE_ACTIVE: u32 = 0x1;
    let mut out = Vec::new();
    for i in 0..32u32 {
        let mut d = DisplayDeviceW { cb: std::mem::size_of::<DisplayDeviceW>() as u32, device_name: [0; 32], device_string: [0; 128], state_flags: 0, device_id: [0; 128], device_key: [0; 128] };
        // SAFETY: the struct is the documented layout, its size in `cb`, and outlives the call
        if unsafe { EnumDisplayDevicesW(std::ptr::null(), i, &mut d, 0) } == 0 {
            break;
        }
        if d.state_flags & DISPLAY_DEVICE_ACTIVE == 0 {
            continue;
        }
        let n = d.device_string.iter().position(|&c| c == 0).unwrap_or(d.device_string.len());
        out.push(String::from_utf16_lossy(&d.device_string[..n]));
    }
    out
}

/// No adapter, or only the ones Windows draws by itself without a GPU driver.
fn basic_display_only(adapters: &[String]) -> bool {
    adapters.is_empty()
        || adapters.iter().all(|a| {
            let l = a.to_ascii_lowercase();
            ["basic display", "basic render", "hyper-v video", "remote display", "rdp "].iter().any(|k| l.contains(k))
        })
}

#[cfg(test)]
mod renderer_pick_tests {
    use super::basic_display_only;

    #[test]
    fn basic_adapters_are_told_from_gpus() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(basic_display_only(&s(&[])));
        assert!(basic_display_only(&s(&["Microsoft Basic Display Adapter"])));
        assert!(basic_display_only(&s(&["Microsoft Hyper-V Video", "Microsoft Basic Display Adapter"])));
        assert!(!basic_display_only(&s(&["NVIDIA GeForce GTX 1050", "Intel(R) UHD Graphics 630"])));
        assert!(!basic_display_only(&s(&["Microsoft Basic Display Adapter", "AMD Radeon RX 6800"])));
        assert!(!basic_display_only(&s(&["VMware SVGA 3D"])));
    }
}

/// The window's title: the case's name, or the timelines'.
pub(crate) fn window_title(case: &Option<String>, files: &[String]) -> String {
    let name = |f: &String| std::path::Path::new(f).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| f.clone());
    match case {
        Some(c) => format!("masstin — {}", name(c)),
        None if files.is_empty() => "masstin".to_string(),
        None => format!("masstin — {}", files.iter().map(name).collect::<Vec<_>>().join(", ")),
    }
}

/// What is said of a `--renderer` that is neither of the two.
pub(crate) fn renderer_unknown(asked: &str) -> String {
    codes::msg(codes::RENDERER, format!("unknown renderer '{}': glow (OpenGL) or software (the CPU)", asked))
}

/// What `--filter`, `--select`, `--rows` and `--renderer` ask, read before
/// anything is opened: a mistake in them is said on the console, with its
/// code, and no window comes up half asked for.
pub fn check_options(opts: &Options) -> Result<(), String> {
    for f in &opts.filters {
        app::check_filter(f)?;
    }
    if let Some(s) = &opts.select {
        app::check_select(s)?;
    }
    if let Some(r) = &opts.rows {
        app::parse_rows(r)?;
    }
    for e in &opts.events {
        app::check_event(e)?;
    }
    if let Some(r) = opts.renderer.as_deref().map(|r| r.trim().to_ascii_lowercase()) {
        if !matches!(r.as_str(), "" | "software" | "soft" | "cpu" | "glow" | "opengl") {
            return Err(renderer_unknown(&r));
        }
    }
    Ok(())
}

/// `-a mark`: a verdict and notes written on rows of timelines, as the
/// window writes them. `rows` is `--rows` (`12,57` or `N:LINE`), `verdict`
/// one of `suspicious`, `confirmed`, `benign`, `none`; a `None` keeps what
/// each row has. Gives what was done, in a sentence.
pub fn mark_rows(files: &[String], rows: &str, verdict: Option<&str>, notes: Option<&str>) -> Result<String, String> {
    use store::{verdict_code, VERDICT_NAMES};
    if rows.trim().is_empty() {
        return Err(codes::msg(codes::MARK_NOTHING, "mark: no row given. Name the rows by their line in the file with --rows LINE,LINE (the header is line 1, the first row 2)"));
    }
    if verdict.is_none() && notes.is_none() {
        return Err(codes::msg(codes::MARK_NOTHING, "mark: nothing to write. Give --verdict suspicious|confirmed|benign|none, --notes TEXT, or both"));
    }
    let rows = app::parse_rows(rows)?;
    let verdict: Option<u8> = match verdict.map(|v| v.trim().to_ascii_lowercase()) {
        None => None,
        Some(v) if matches!(v.as_str(), "none" | "clear" | "") => Some(0),
        Some(v) => match VERDICT_NAMES.iter().position(|n| !n.is_empty() && *n == v) {
            Some(k) => Some(k as u8),
            None => return Err(codes::msg(codes::MARK_VERDICT, format!("mark: `{}` is not a verdict. It is one of suspicious, confirmed, benign, or none to take it off", v))),
        },
    };
    if let Some(n) = notes {
        if n.contains(['\n', '\r']) {
            return Err(codes::msg(codes::MARK_NOTE, "mark: the notes have a line break. A note is one line of the timeline: write it in one"));
        }
    }
    let mut store = open_store(files)?;
    // what each row keeps of what was not given, so rows that keep the same go in one writing
    let mut groups: Vec<((u8, String), Vec<(u16, u32)>)> = Vec::new();
    for &row in &rows {
        let (v, n) = match (verdict, notes) {
            (Some(v), Some(n)) => (v, n.trim().to_string()),
            (v, n) => {
                let fields = store.raw_row(row.0, row.1).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        codes::msg(codes::ROW_GONE, format!("mark: line {} is not in the timeline{} ({} rows): nothing written", row.1 as u64 + 2, if files.len() > 1 { format!(" number {}", row.0 + 1) } else { String::new() }, store.file_rows(row.0)))
                    } else {
                        codes::msg(codes::ROW_READ, format!("mark: line {} cannot be read: {}", row.1 as u64 + 2, e))
                    }
                })?;
                (v.unwrap_or_else(|| verdict_code(fields.get(17).map_or("", |s| s.trim()))), n.map(|n| n.trim().to_string()).unwrap_or_else(|| fields.get(18).cloned().unwrap_or_default()))
            }
        };
        match groups.iter_mut().find(|(k, _)| *k == (v, n.clone())) {
            Some((_, list)) => list.push(row),
            None => groups.push(((v, n), vec![row])),
        }
    }
    let mut written = 0usize;
    for ((v, n), list) in &groups {
        written += store.mark(list, *v, n).map_err(|e| e.to_string())?;
    }
    let what = match (verdict, notes) {
        (Some(0), None) => "the verdict taken off".to_string(),
        (Some(v), None) => format!("verdict {}", VERDICT_NAMES[v as usize]),
        (None, Some(_)) => "the notes".to_string(),
        (Some(0), Some(_)) => "the verdict taken off, and the notes".to_string(),
        (Some(v), Some(_)) => format!("verdict {} and the notes", VERDICT_NAMES[v as usize]),
        (None, None) => String::new(),
    };
    Ok(format!("{} row(s) written: {}", written, what))
}

/// The timelines read for a command that does what the window does, with
/// the code of what went wrong: no file, or not a timeline.
fn open_store(files: &[String]) -> Result<store::Store, String> {
    if files.is_empty() {
        return Err(codes::msg(codes::OPEN, "no timeline given: name it with -f"));
    }
    store::Store::load(files, 0.05).map_err(|e| {
        let text = e.to_string();
        if codes::of(&text).is_some() { text } else { codes::msg(codes::OPEN, text) }
    })
}

/// Open the window; returns when it is closed.
pub fn run(mut opts: Options) -> Result<(), Box<dyn std::error::Error>> {
    let clock = std::time::Instant::now();
    check_options(&opts)?;
    if opts.case.is_none() {
        if let Some(k) = opts.files.iter().position(|f| case::is_case(f)) {
            opts.case = Some(opts.files.remove(k));
        }
    }
    // a timeline that has its masstin file next to it is opened as that case
    if opts.case.is_none() {
        if let Some((p, c)) = case::of_timeline(&opts.files) {
            c.save(&p).map_err(|e| format!("cannot write {}: {}", p.display(), e))?;
            opts.case = Some(p.to_string_lossy().to_string());
        }
    }
    let mut case_merges = None;
    if let Some(p) = opts.case.clone() {
        let c = case::open_for(std::path::Path::new(&p), &opts.files)?;
        crate::banner::print_info(&format!("Case: {} (the views, the style, the story and the notes are kept in it)", p));
        opts.files = c.timelines;
        case_merges = Some(c.views.merges);
    }
    let store = if opts.files.is_empty() {
        crate::banner::print_phase("1", "2", "No timeline given: the window opens on its welcome (open one, or drop evidence on it)");
        store::Store::load_with(&[], opts.alpha, &[])?
    } else {
        crate::banner::print_phase("1", "2", "Reading the timeline...");
        for f in &opts.files {
            crate::banner::print_phase_detail("File:", f);
        }
        let merges = case_merges.unwrap_or_else(|| views::ViewsFile::load(&views::ViewsFile::path_for(&opts.files[0])).merges);
        store::Store::load_with(&opts.files, opts.alpha, &merges)?
    };
    if !opts.files.is_empty() {
    crate::banner::print_phase_result(&format!(
        "{} rows: {} edges between {} hosts, {} accounts; {} row(s) without an origin, {} with an unreadable time ({:.1}s)",
        store.rows_total,
        store.edges.len(),
        store.hosts.len(),
        store.users.len(),
        store.rows_without_origin,
        store.rows_bad_time,
        clock.elapsed().as_secs_f64()
    ));
    }
    crate::banner::print_phase("2", "2", "Opening the viewer (close the window to end)");
    // the window's own pool (the CPU rasteriser's primitives): every core but
    // one, which the window's thread and the system keep; on two cores a
    // single helper, so nothing waits on three threads sharing two cores
    let _ = rayon::ThreadPoolBuilder::new().num_threads(pool_threads(cores())).thread_name(|i| format!("masstin-view-{}", i)).build_global();
    let title = window_title(&opts.case, &opts.files);
    let icon = image::load_from_memory(include_bytes!("../../resources/masstin_icon.png")).ok().map(|img| {
        let rgba = img.to_rgba8();
        let (w, h) = (rgba.width(), rgba.height());
        std::sync::Arc::new(egui::IconData { rgba: rgba.into_raw(), width: w, height: h })
    });
    let mut viewport = egui::ViewportBuilder::default().with_title(&title).with_inner_size([1460.0, 900.0]).with_min_inner_size([900.0, 600.0]).with_app_id("masstin");
    if let Some(icon) = icon {
        viewport = viewport.with_icon(icon);
    }
    let asked = opts.renderer.clone().or_else(|| std::env::var("MASSTIN_VIEW_RENDERER").ok()).unwrap_or_default().trim().to_ascii_lowercase();
    let (backend, why) = match asked.as_str() {
        "software" | "soft" | "cpu" => (Backend::Software, "asked for".to_string()),
        "glow" | "opengl" => (Backend::Glow, String::new()),
        "" => pick_renderer(),
        other => return Err(Box::from(renderer_unknown(other))),
    };
    let app_opts = opts;
    match backend {
        Backend::Software => {
            crate::banner::print_info(&format!("Renderer: software, drawn by the CPU ({})", why));
            let ctx = egui::Context::default();
            // where a frame's time goes, under the name masstin has always given the switch
            if let Some(v) = std::env::var_os("MASSTIN_VIEW_DEBUG").filter(|_| std::env::var_os("SOFTWIN_VIEW_DEBUG").is_none()) {
                std::env::set_var("SOFTWIN_VIEW_DEBUG", v);
            }
            let info = format!("software · masstin's CPU rasteriser · {}", softwin::simd_name());
            let viewer = app::Viewer::create(&ctx, info, store, app_opts);
            softwin::run(viewport, ctx, viewer).map_err(Box::<dyn std::error::Error>::from)?;
        }
        Backend::Glow => {
            let native = eframe::NativeOptions { viewport, renderer: eframe::Renderer::Glow, ..Default::default() };
            eframe::run_native("masstin", native, Box::new(move |cc| Ok(Box::new(app::Viewer::new(cc, store, app_opts))))).map_err(|e| Box::<dyn std::error::Error>::from(e.to_string()))?;
        }
    }
    Ok(())
}

/// The cores the window may count on: what the system gives the process, or
/// `MASSTIN_VIEW_CORES` (to try a small machine's behaviour on a big one).
pub(crate) fn cores() -> usize {
    cores_from(std::env::var("MASSTIN_VIEW_CORES").ok().as_deref(), std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1))
}

/// [`cores`] from the variable's text and what the system says.
pub(crate) fn cores_from(var: Option<&str>, system: usize) -> usize {
    var.and_then(|s| s.trim().parse::<usize>().ok()).filter(|&n| n >= 1).unwrap_or(system).max(1)
}

/// The window's pool: every core but one, one at least.
pub(crate) fn pool_threads(cores: usize) -> usize {
    cores.saturating_sub(1).max(1)
}

/// A big graph's layout ticks on a worker only with a core to spare for it
/// besides the window's and the rasteriser's: four cores or more. On two, the
/// worker took a core the drawing needed and the frames came slower than
/// with the ticks in the frame (measured on a two-core VM over remote desktop).
pub(crate) fn layout_worker_pays(cores: usize) -> bool {
    cores >= 4
}

#[cfg(test)]
mod cores_tests {
    use super::*;

    #[test]
    fn the_window_sizes_its_help_by_the_cores() {
        assert_eq!(cores_from(None, 12), 12);
        assert_eq!(cores_from(Some("2"), 12), 2);
        assert_eq!(cores_from(Some("0"), 12), 12, "not a figure: the system's");
        assert_eq!(cores_from(Some("x"), 8), 8);
        assert_eq!(cores_from(None, 0), 1);
        assert_eq!(pool_threads(12), 11);
        assert_eq!(pool_threads(2), 1);
        assert_eq!(pool_threads(1), 1);
        assert!(layout_worker_pays(4) && layout_worker_pays(12));
        assert!(!layout_worker_pays(2) && !layout_worker_pays(3));
    }

/// `-a mark`: what the window's Mark does, from a console.
#[cfg(test)]
mod mark_tests {
    use super::*;

    fn timeline(name: &str) -> (std::path::PathBuf, Vec<String>) {
        let dir = std::env::temp_dir().join(format!("masstin-mark-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("timeline.csv");
        let row = |day: u32, dst: &str, tail: &str| format!("2026-01-{:02}T10:00:00Z,{},SUCCESSFUL_LOGON,4624,3,alice,CORP,WS01,,,,0x1,,Security.evtx,{}", day, dst, tail);
        let body = [crate::csv_out::HEADER.to_string(), row(1, "SRV01", ",,,,"), row(2, "SRV02", ",,,suspicious,first look"), row(3, "SRV03", "significant,40,rare,,")].join("\n");
        std::fs::write(&path, format!("{}\n", body)).unwrap();
        (dir, vec![path.to_string_lossy().to_string()])
    }

    fn tails(files: &[String]) -> Vec<String> {
        std::fs::read_to_string(&files[0]).unwrap().lines().skip(1).map(|l| l.split("Security.evtx,").nth(1).unwrap().to_string()).collect()
    }

    #[test]
    fn rows_are_marked_from_the_command_line() {
        let (dir, files) = timeline("ok");
        // both: written on the rows named and on no other
        let said = mark_rows(&files, "2,4", Some("confirmed"), Some("lateral movement, ticket 12")).unwrap();
        assert_eq!(said, "2 row(s) written: verdict confirmed and the notes");
        assert_eq!(tails(&files), [",,,confirmed,\"lateral movement, ticket 12\"", ",,,suspicious,first look", "significant,40,rare,confirmed,\"lateral movement, ticket 12\""]);
        // the verdict alone: each row keeps its notes
        mark_rows(&files, "2,3", Some("Benign"), None).unwrap();
        assert_eq!(tails(&files)[..2], [",,,benign,\"lateral movement, ticket 12\"", ",,,benign,first look"]);
        // the notes alone: each row keeps its verdict
        mark_rows(&files, "3,4", None, Some("checked")).unwrap();
        assert_eq!(tails(&files)[1..], [",,,benign,checked", "significant,40,rare,confirmed,checked"]);
        // none takes the verdict off, an empty text the notes
        assert_eq!(mark_rows(&files, "1:3", Some("none"), Some("")).unwrap(), "1 row(s) written: the verdict taken off, and the notes");
        assert_eq!(tails(&files)[1], ",,,,");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mark_that_cannot_be_made_says_why_and_writes_nothing() {
        let (dir, files) = timeline("refused");
        let before = std::fs::read_to_string(&files[0]).unwrap();
        let code = |r: Result<String, String>| codes::of(&r.unwrap_err()).unwrap_or("no code");
        assert_eq!(code(mark_rows(&files, "", Some("benign"), None)), codes::MARK_NOTHING);
        assert_eq!(code(mark_rows(&files, "2", None, None)), codes::MARK_NOTHING);
        assert_eq!(code(mark_rows(&files, "2", Some("malicious"), None)), codes::MARK_VERDICT);
        assert_eq!(code(mark_rows(&files, "2", None, Some("two\nlines"))), codes::MARK_NOTE);
        assert_eq!(code(mark_rows(&files, "1", Some("benign"), None)), codes::ROWS_OPTION, "line 1 is the header");
        assert_eq!(code(mark_rows(&files, "2,x", Some("benign"), None)), codes::ROWS_OPTION);
        assert_eq!(code(mark_rows(&files, "2,9", Some("benign"), Some("x"))), codes::ROW_GONE);
        assert_eq!(code(mark_rows(&files, "9", Some("benign"), None)), codes::ROW_GONE);
        assert_eq!(code(mark_rows(&files, "2:2", Some("benign"), Some("x"))), codes::ROW_GONE, "there is no second timeline");
        assert_eq!(code(mark_rows(&[], "2", Some("benign"), None)), codes::OPEN);
        assert_eq!(code(mark_rows(&[dir.join("no.csv").to_string_lossy().to_string()], "2", Some("benign"), None)), codes::OPEN);
        let other = dir.join("other.csv");
        std::fs::write(&other, "a,b\n1,2\n").unwrap();
        assert_eq!(code(mark_rows(&[other.to_string_lossy().to_string()], "2", Some("benign"), None)), codes::NOT_TIMELINE);
        assert_eq!(std::fs::read_to_string(&files[0]).unwrap(), before, "nothing written by any of them");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_options_of_the_window_are_checked_before_it_opens() {
        let opts = |events: &[&str], renderer: Option<&str>| Options { files: Vec::new(), alpha: 0.05, focus: None, rows: None, events: events.iter().map(|s| s.to_string()).collect(), start: None, end: None, renderer: renderer.map(str::to_string), case: None, filters: Vec::new(), select: None };
        assert!(check_options(&opts(&["2026-01-03 10:00:00,alice,WS01,SRV01", ",alice,,SRV01"], None)).is_ok());
        for bad in ["alice", ",,,", "yesterday,alice,WS01,SRV01"] {
            assert_eq!(codes::of(&check_options(&opts(&[bad], None)).unwrap_err()), Some(codes::EVENT_OPTION), "{bad}");
        }
        assert_eq!(codes::of(&check_options(&opts(&[], Some("directx"))).unwrap_err()), Some(codes::RENDERER));
        assert!(check_options(&opts(&[], Some("glow"))).is_ok());
    }
}
}
