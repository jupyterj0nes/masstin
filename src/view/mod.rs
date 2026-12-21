//! `-a view`: the graph viewer, a window of masstin's own.
//!
//! One timeline (or several) is read into memory (`store`), the analyst's
//! filter selects a graph from it (`query`), a force simulation lays it
//! out (`layout`) and `app` draws it the way Neo4j Browser draws a graph:
//! coloured circles with the host name inside, thin edges carrying the
//! account, a details pane for what is selected. Marks (verdict, notes)
//! go straight into the CSV. No server, no browser.

pub(crate) mod adopt;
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
    /// keep the motion and the effects on where the window would turn them
    /// off by itself (drawn by the CPU, slow frames): `--motion`
    pub motion: bool,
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
/// times quicker than WARP measured over RDP. Linux and macOS keep OpenGL,
/// and go to the CPU only when OpenGL cannot open the window
/// ([`after_opengl_failed`]). The look at the machine is the `softwin`
/// crate's, the same every tool of the family asks.
fn pick_renderer() -> (Backend, String) {
    let (on_cpu, why) = softwin::should_draw_on_cpu();
    if std::env::var_os("MASSTIN_VIEW_DEBUG").is_some() {
        eprintln!("[view] renderer picked by the machine: {} ({})", if on_cpu { "software" } else { "glow" }, why);
    }
    if on_cpu { (Backend::Software, why) } else { (Backend::Glow, String::new()) }
}

/// OpenGL did not open the window: what happens next. `asked_for_opengl`:
/// `--renderer glow` was given, so nothing else is tried. `untouched`: the
/// timeline read is still here to hand to the other renderer (OpenGL failed
/// before the window existed, which is how a missing driver fails).
/// Ok: the line to say before the CPU draws the window. Err: what the
/// command ends with (`E-VIEW-WINDOW`).
pub(crate) fn after_opengl_failed(error: &str, asked_for_opengl: bool, untouched: bool) -> Result<String, String> {
    if asked_for_opengl {
        return Err(codes::msg(codes::WINDOW, format!("OpenGL could not open the window ({}), and `--renderer glow` asks for OpenGL alone. Leave the option out, or give `--renderer software`, and masstin's CPU rasteriser draws the window", error)));
    }
    if !untouched {
        return Err(codes::msg(codes::WINDOW, format!("the window drawn by OpenGL ended with an error: {}. `--renderer software` draws it with the CPU", error)));
    }
    Ok(format!("OpenGL could not open the window ({}): drawn by the CPU instead (masstin's own rasteriser; `--renderer software` asks for it from the start)", error))
}

#[cfg(test)]
mod renderer_pick_tests {
    use super::*;

    #[test]
    fn when_opengl_cannot_open_the_window_the_cpu_draws_it() {
        // nothing asked: the CPU, with one line that says why
        let line = after_opengl_failed("no suitable GL config", false, true).unwrap();
        assert!(line.starts_with("OpenGL could not open the window (no suitable GL config): drawn by the CPU instead"), "{line}");
        assert!(!line.contains('\n'), "one line");
        // OpenGL asked for by name: the failure ends the command, with its code
        let e = after_opengl_failed("no suitable GL config", true, true).unwrap_err();
        assert_eq!(codes::of(&e), Some(codes::WINDOW));
        assert!(e.contains("--renderer software"), "{e}");
        // the window had opened and then failed: the timeline went with it
        let e = after_opengl_failed("context lost", false, false).unwrap_err();
        assert_eq!(codes::of(&e), Some(codes::WINDOW));
    }

    #[test]
    fn the_command_is_run_again_on_the_cpu_as_it_was_typed() {
        let args: Vec<std::ffi::OsString> = ["-a", "view", "-f", "WS01.csv", "--filter", "+alice"].iter().map(Into::into).collect();
        let c = on_cpu_again(std::path::Path::new("/opt/masstin"), &args);
        assert_eq!(c.get_program(), "/opt/masstin");
        assert_eq!(c.get_args().collect::<Vec<_>>(), args.iter().map(|a| a.as_os_str()).collect::<Vec<_>>());
        let env: Vec<(String, String)> = c.get_envs().map(|(k, v)| (k.to_string_lossy().to_string(), v.unwrap().to_string_lossy().to_string())).collect();
        assert!(env.contains(&("MASSTIN_VIEW_RENDERER".to_string(), "software".to_string())), "{:?}", env);
        assert!(env.contains(&(FELL_BACK.to_string(), "1".to_string())), "it cannot fall back twice, and says why the CPU draws");
    }

    #[test]
    fn the_machine_is_asked_once_and_says_why() {
        let (backend, why) = pick_renderer();
        // a machine that draws with the CPU says why; one with OpenGL has nothing to say
        assert_eq!(backend == Backend::Software, !why.is_empty());
        #[cfg(not(windows))]
        assert!(backend == Backend::Glow || softwin::should_draw_on_cpu().0);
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

/// The parts of what the window keeps of a timeline that this masstin does
/// not read (`E-VIEW-STATE-UNREAD`), for `-a state` (see `case::unread_of`).
pub fn unread_of(timeline: &str) -> Vec<String> {
    case::unread_of(timeline)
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
    let mut case_merges = None;
    if let Some(p) = opts.case.clone() {
        let c = case::open_for(std::path::Path::new(&p), &opts.files)?;
        crate::banner::print_info(&format!("Case: {} (the views, the style, the story and the notes are kept in it)", p));
        opts.files = c.timelines;
        case_merges = Some(c.views.merges);
    } else if let Some(own) = case::of_timeline(&opts.files) {
        // no case named: what is kept goes to the timeline's own file, which
        // is made by the first thing worth keeping (the window reads it again
        // and says what went wrong with it, if anything did)
        let why = if own.home.in_case() { "the timeline is inside an agentc00pr case: one file for the whole case, nothing next to the timeline" } else if own.home.file.is_file() { "next to the timeline" } else { "next to the timeline; made when there is something to keep" };
        crate::banner::print_info(&format!("Kept in: {} (the views, the style, the story and the notes of this timeline; {})", own.home.file.display(), why));
        case_merges = Some(own.case.views.merges);
    }
    let store = if opts.files.is_empty() {
        crate::banner::print_phase("1", "2", "No timeline given: the window opens on its welcome (open one, or drop evidence on it)");
        store::Store::load_with(&[], opts.alpha, &[])?
    } else {
        crate::banner::print_phase("1", "2", "Reading the timeline...");
        for f in &opts.files {
            crate::banner::print_phase_detail("File:", f);
        }
        let merges = case_merges.unwrap_or_default();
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
            let why = if std::env::var_os(FELL_BACK).is_some() { "OpenGL could not open the window".to_string() } else { why };
            crate::banner::print_info(&format!("Renderer: software, drawn by the CPU ({})", why));
            run_software(viewport, store, app_opts)?;
        }
        Backend::Glow => {
            let native = eframe::NativeOptions { viewport: viewport.clone(), renderer: eframe::Renderer::Glow, ..Default::default() };
            // the timeline read goes to whichever of the two opens the window:
            // OpenGL takes it when its window is made, so after a failure
            // before that it is still here for the CPU
            let load = std::rc::Rc::new(std::cell::RefCell::new(Some((store, app_opts))));
            let for_opengl = load.clone();
            let ran = eframe::run_native(
                "masstin",
                native,
                Box::new(move |cc| match for_opengl.borrow_mut().take() {
                    Some((store, opts)) => Ok(Box::new(app::Viewer::new(cc, store, opts)) as Box<dyn eframe::App>),
                    None => Err("the window was asked for twice".into()),
                }),
            );
            if let Err(e) = ran {
                let rest = load.borrow_mut().take();
                let line = after_opengl_failed(&e.to_string(), matches!(asked.as_str(), "glow" | "opengl"), rest.is_some())?;
                // the timeline is read again by the process that draws it
                drop(rest);
                crate::banner::print_info(&line);
                let exe = std::env::current_exe().map_err(|e| codes::msg(codes::WINDOW, format!("OpenGL could not open the window, and masstin could not find itself to start again on the CPU: {}", e)))?;
                let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
                let ended = on_cpu_again(&exe, &args).status().map_err(|e| codes::msg(codes::WINDOW, format!("OpenGL could not open the window, and masstin could not be started again on the CPU: {}", e)))?;
                if !ended.success() {
                    return Err(Box::from(codes::msg(codes::WINDOW, format!("OpenGL could not open the window, and the window drawn by the CPU ended with an error ({})", ended))));
                }
            }
        }
    }
    Ok(())
}

/// Set for the process [`on_cpu_again`] starts: it says why the CPU draws.
const FELL_BACK: &str = "MASSTIN_VIEW_FELL_BACK";

/// The same command once more, drawn by the CPU. A process has one window
/// system loop for its whole life (winit refuses a second one), and OpenGL's
/// attempt made it: the CPU's window cannot open in this process after
/// that, so it opens in a new one of the same command, with the renderer
/// said through the environment. That one cannot fall back again.
pub(crate) fn on_cpu_again(exe: &std::path::Path, args: &[std::ffi::OsString]) -> std::process::Command {
    let mut c = std::process::Command::new(exe);
    c.args(args).env("MASSTIN_VIEW_RENDERER", "software").env(FELL_BACK, "1");
    c
}

/// The window drawn by the CPU, in the `softwin` crate's window.
fn run_software(viewport: egui::ViewportBuilder, store: store::Store, opts: Options) -> Result<(), String> {
    let ctx = egui::Context::default();
    // where a frame's time goes, under the name masstin has always given the switch
    if let Some(v) = std::env::var_os("MASSTIN_VIEW_DEBUG").filter(|_| std::env::var_os("SOFTWIN_VIEW_DEBUG").is_none()) {
        std::env::set_var("SOFTWIN_VIEW_DEBUG", v);
    }
    let info = format!("software · masstin's CPU rasteriser · {}", softwin::simd_name());
    let viewer = app::Viewer::create(&ctx, info, store, opts);
    softwin::run(viewport, ctx, viewer).map_err(|e| e.to_string())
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
        let opts = |events: &[&str], renderer: Option<&str>| Options { files: Vec::new(), alpha: 0.05, focus: None, rows: None, events: events.iter().map(|s| s.to_string()).collect(), start: None, end: None, renderer: renderer.map(str::to_string), case: None, filters: Vec::new(), select: None, motion: false };
        assert!(check_options(&opts(&["2026-01-03 10:00:00,alice,WS01,SRV01", ",alice,,SRV01"], None)).is_ok());
        for bad in ["alice", ",,,", "yesterday,alice,WS01,SRV01"] {
            assert_eq!(codes::of(&check_options(&opts(&[bad], None)).unwrap_err()), Some(codes::EVENT_OPTION), "{bad}");
        }
        assert_eq!(codes::of(&check_options(&opts(&[], Some("directx"))).unwrap_err()), Some(codes::RENDERER));
        assert!(check_options(&opts(&[], Some("glow"))).is_ok());
    }
}
}
