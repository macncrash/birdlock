//! birdlock: username and email account search, with a case file for the
//! notes, pages, and checks that follow.
//!
//! Site lists come from WhatsMyName and Sherlock. Email sites come from
//! Blackbird. HTTP is the system curl binary, with TLS verification left on.

use std::env;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, ExitCode};
use std::time::Duration;

use birdlock::catalog::{self, Catalog, Paths};
use birdlock::dossier::{self, Hit as DossierHit};
use birdlock::export;
use birdlock::http::CurlClient;
use birdlock::maigret_check::Claim;
use birdlock::maigret_db::MaigretDb;
use birdlock::maigret_scan::{self, AccountHit, ScanOptions};
use birdlock::ops;
use birdlock::query;
use birdlock::scan::{self, Hit, Options, Status};
use birdlock::web::{self, WebOptions};
use birdlock::{case, doctor, page, report};

const WMN_URL: &str =
    "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json";
const USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0";

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("birdlock: {err}");
            ExitCode::from(1)
        }
    }
}

fn real_main() -> Result<(), String> {
    let args = Args::parse(env::args().skip(1))?;
    match args.command {
        Command::Help => {
            print!("{}", HELP);
            Ok(())
        }
        Command::Update => update_wmn(&resolve("wmn-data.json", args.wmn.as_deref())),
        Command::List => {
            let catalog = load_catalog(&args)?;
            for warning in &catalog.warnings {
                eprintln!("birdlock: {warning}");
            }
            let nsfw = catalog.user_sites.iter().filter(|s| s.nsfw).count();
            println!(
                "user sites: {} (wmn {}, sherlock {}, merged {}, nsfw {})",
                catalog.user_sites.len(),
                catalog.wmn_count,
                catalog.sherlock_count,
                catalog.merged_count,
                nsfw
            );
            println!("email sites: {}", catalog.email_sites.len());
            if !catalog.warnings.is_empty() {
                println!("warnings: {}", catalog.warnings.len());
            }
            Ok(())
        }
        Command::User(ref names) => scan_accounts(&args, names, "user"),
        Command::Email(ref emails) => scan_accounts(&args, emails, "email"),
        Command::Case { ref sub, ref rest } => cmd_case(&args, sub, rest),
        Command::Report => cmd_report(&args),
        Command::Page(ref urls) => cmd_page(&args, urls),
        Command::Doctor => cmd_doctor(&args),
        Command::Dossier(ref names) => cmd_dossier(&args, names),
        Command::DossierUpdate => cmd_dossier_update(),
        Command::Web(port) => cmd_web(&args, port),
    }
}

fn scan_accounts(args: &Args, inputs: &[String], kind: &str) -> Result<(), String> {
    if inputs.is_empty() {
        return Err(format!("pass at least one {kind}"));
    }
    let active = active_case(args, false)?;
    let catalog = load_catalog(args)?;
    for warning in &catalog.warnings {
        eprintln!("birdlock: {warning}");
    }
    let filter = match &args.filter {
        Some(text) => Some(query::parse_filter(text)?),
        None => None,
    };
    let pool = if kind == "email" {
        &catalog.email_sites
    } else {
        &catalog.user_sites
    };
    let sites = query::select_sites(pool, &args.sites, args.nsfw, filter.as_ref())?;
    if sites.is_empty() {
        return Err("no sites to search".into());
    }
    let accounts = if kind == "user" {
        let expanded: Vec<String> = inputs.iter().flat_map(|n| query::expand_brace(n)).collect();
        if args.permute || args.permute_all {
            if expanded.len() < 2 && !args.permute_all {
                return Err("permute needs at least two usernames".into());
            }
            query::permute(&expanded, args.permute_all)
        } else {
            expanded
        }
    } else {
        inputs.to_vec()
    };
    if accounts.is_empty() {
        return Err(format!("no {kind}s to search"));
    }
    eprintln!(
        "searching {} {kind}{} across {} sites",
        accounts.len(),
        if accounts.len() == 1 { "" } else { "s" },
        sites.len()
    );

    let opts = Options {
        timeout: Duration::from_secs(args.timeout),
        jobs: args.jobs,
        proxy: args.proxy.clone(),
        user_agent: args.user_agent.clone(),
        verbose: args.verbose,
        print_all: args.print_all,
        color: args.color && io::stdout().is_terminal(),
        dump_dir: args.dump.clone(),
        print: true,
    };
    let client = CurlClient;
    let mut all: Vec<Hit> = Vec::new();
    for account in &accounts {
        let hits = scan::run(&sites, account, kind, &client, &opts);
        if let Some(case) = &active {
            let rows = case::account_records(account, kind, sites.len(), &hits);
            let n = rows.len();
            case::append_all(case, &rows)?;
            eprintln!("recorded {n} rows in case {}", case.name);
        }
        all.extend(hits);
    }
    let exported: Vec<Hit> = if args.print_all {
        all.into_iter()
            .filter(|h| h.status != Status::Illegal)
            .collect()
    } else {
        all.into_iter()
            .filter(|h| h.status == Status::Found)
            .collect()
    };
    if let Some(path) = &args.json {
        export::write_json(path, &exported)
            .map_err(|e| format!("writing {}: {e}", path.display()))?;
        eprintln!("wrote {}", path.display());
    }
    if let Some(path) = &args.csv {
        export::write_csv(path, &exported)
            .map_err(|e| format!("writing {}: {e}", path.display()))?;
        eprintln!("wrote {}", path.display());
    }
    if let Some(path) = &args.txt {
        export::write_txt(path, &exported)
            .map_err(|e| format!("writing {}: {e}", path.display()))?;
        eprintln!("wrote {}", path.display());
    }
    Ok(())
}

fn cmd_case(args: &Args, sub: &str, rest: &[String]) -> Result<(), String> {
    let root = case::cases_root();
    match sub {
        "" | "show" => {
            if rest.len() > 1 {
                return Err("case show takes at most one name".into());
            }
            let case = if let Some(name) = rest.first() {
                case::open(&root, name)?
            } else {
                require_case(args)?
            };
            show_case(&case)
        }
        "new" => {
            if rest.len() != 1 {
                return Err("usage: birdlock case new NAME".into());
            }
            let subject = args.subject.clone().unwrap_or_default();
            let case = case::create(&root, &rest[0], &subject)?;
            case::set_current(&root, &case.name)?;
            println!("created case {}", case.name);
            println!("subject: {}", case.subject);
            println!("directory: {}", case.dir.display());
            Ok(())
        }
        "use" => {
            if rest.len() != 1 {
                return Err("usage: birdlock case use NAME".into());
            }
            case::set_current(&root, &rest[0])?;
            println!("using case {}", rest[0]);
            Ok(())
        }
        "note" => {
            if rest.is_empty() {
                return Err("usage: birdlock case note TEXT".into());
            }
            let case = require_case(args)?;
            let mut note = case::Record::new("case", &case.subject, "note", "note");
            note.detail = rest.join(" ");
            case::append(&case, &note)?;
            println!("noted in case {}", case.name);
            Ok(())
        }
        "list" => {
            if !rest.is_empty() {
                return Err("case list takes no arguments".into());
            }
            let names = case::list(&root)?;
            let current = case::current_name(&root)?;
            if names.is_empty() {
                println!("no cases");
                return Ok(());
            }
            for name in names {
                if current.as_deref() == Some(name.as_str()) {
                    println!("* {name}");
                } else {
                    println!("  {name}");
                }
            }
            Ok(())
        }
        other => Err(format!(
            "unknown case command {other:?}. Use new, use, show, note, or list."
        )),
    }
}

fn show_case(case: &case::Case) -> Result<(), String> {
    println!("case {}", case.name);
    println!("subject: {}", case.subject);
    println!("opened: {}", case.opened);
    println!("directory: {}", case.dir.display());
    let records = case::read_records(case)?;
    println!("records: {}", records.len());
    let mut counts: Vec<(String, usize)> = Vec::new();
    for record in &records {
        if let Some((_, n)) = counts
            .iter_mut()
            .find(|(module, _)| module == &record.module)
        {
            *n += 1;
        } else {
            counts.push((record.module.clone(), 1));
        }
    }
    for (module, n) in &counts {
        println!("  {module} {n}");
    }
    println!("notes:");
    let mut notes = 0;
    for record in records
        .iter()
        .filter(|r| r.module == "case" && r.kind == "note")
    {
        notes += 1;
        println!("  {}", record.detail);
    }
    if notes == 0 {
        println!("  (none)");
    }
    println!("found:");
    let mut found = 0;
    for record in records
        .iter()
        .filter(|r| r.module == "account" && r.status == "found")
    {
        found += 1;
        let name = if record.name.is_empty() {
            "(unnamed)"
        } else {
            record.name.as_str()
        };
        println!("  {name}  {}", record.url);
    }
    if found == 0 {
        println!("  (none)");
    }
    println!("pages:");
    let mut pages = 0;
    for record in records
        .iter()
        .filter(|r| r.module == "page" && r.status == "fetched")
    {
        pages += 1;
        let title = if record.name.is_empty() {
            "(no title)"
        } else {
            record.name.as_str()
        };
        println!("  {title}  {}", record.url);
    }
    if pages == 0 {
        println!("  (none)");
    }
    let waiting = records
        .iter()
        .filter(|r| {
            matches!(
                r.status.as_str(),
                "disputed" | "waf" | "error" | "problem" | "unknown"
            )
        })
        .count();
    println!("needs another look: {waiting}");
    Ok(())
}

fn cmd_report(args: &Args) -> Result<(), String> {
    let case = require_case(args)?;
    let records = case::read_records(&case)?;
    let path = report::write(&case, &records, args.out.as_deref())?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

fn cmd_page(args: &Args, urls: &[String]) -> Result<(), String> {
    let case = require_case(args)?;
    let records = case::read_records(&case)?;
    let targets: Vec<String> = if urls.is_empty() {
        let pending = page::pending(&records);
        if pending.is_empty() {
            return Err("no unfetched URLs in this case. Pass a URL to fetch one.".into());
        }
        pending.into_iter().take(args.limit).collect()
    } else {
        urls.to_vec()
    };
    let client = CurlClient;
    let mut rows = Vec::new();
    for url in &targets {
        eprintln!("fetching {url}");
        let row = page::fetch(
            &client,
            url,
            Duration::from_secs(args.timeout),
            args.proxy.as_deref(),
            &args.user_agent,
        );
        if row.status == "fetched" {
            let title = if row.name.is_empty() {
                "(no title)"
            } else {
                row.name.as_str()
            };
            println!("[+] {title}");
            println!("    {}", row.url);
        } else {
            println!("[!] {url}");
            println!("    {}", row.detail);
        }
        rows.push(row);
    }
    let n = rows.len();
    case::append_all(&case, &rows)?;
    eprintln!("recorded {n} pages in case {}", case.name);
    Ok(())
}

fn cmd_doctor(args: &Args) -> Result<(), String> {
    eprintln!("checking curl, the site lists, and https://example.com");
    let summary = match load_catalog(args) {
        Ok(catalog) => {
            for warning in &catalog.warnings {
                eprintln!("birdlock: {warning}");
            }
            Ok(catalog_summary(&catalog))
        }
        Err(err) => Err(err),
    };
    let opened = active_case(args, false)?;
    let case_records = match &opened {
        Some(case) => Some(case::read_records(case)),
        None => None,
    };
    let input = doctor::gather(
        summary,
        case_records,
        &CurlClient,
        Duration::from_secs(args.timeout),
        args.proxy.as_deref(),
        &args.user_agent,
    );
    let checks = doctor::judge(&input);
    doctor::print_checks(&checks);
    if let Some(case) = opened {
        let rows = doctor::to_records(&checks);
        let n = rows.len();
        case::append_all(&case, &rows)?;
        eprintln!("recorded {n} checks in case {}", case.name);
    }
    Ok(())
}

fn require_case(args: &Args) -> Result<case::Case, String> {
    match active_case(args, true)? {
        Some(case) => Ok(case),
        None => Err("no case is open. Create one with `birdlock case new NAME`.".into()),
    }
}

fn active_case(args: &Args, required: bool) -> Result<Option<case::Case>, String> {
    let root = case::cases_root();
    let name = if let Some(name) = &args.case_name {
        Some(name.clone())
    } else if let Ok(value) = env::var("BIRDLOCK_CASE") {
        let value = value.trim();
        if value.is_empty() {
            case::current_name(&root)?
        } else {
            Some(value.to_string())
        }
    } else {
        case::current_name(&root)?
    };
    match name {
        Some(name) => Ok(Some(case::open(&root, &name)?)),
        None if required => {
            Err("no case is open. Create one with `birdlock case new NAME`.".into())
        }
        None => Ok(None),
    }
}

fn catalog_summary(catalog: &Catalog) -> String {
    let nsfw = catalog.user_sites.iter().filter(|s| s.nsfw).count();
    let mut text = format!(
        "user sites: {} (wmn {}, sherlock {}, merged {}, nsfw {}), email sites: {}",
        catalog.user_sites.len(),
        catalog.wmn_count,
        catalog.sherlock_count,
        catalog.merged_count,
        nsfw,
        catalog.email_sites.len()
    );
    if !catalog.warnings.is_empty() {
        text.push_str(&format!(", warnings: {}", catalog.warnings.len()));
    }
    text
}

fn load_catalog(args: &Args) -> Result<Catalog, String> {
    let paths = match &args.command {
        Command::Email(_) => Paths {
            wmn: None,
            sherlock: None,
            email: Some(resolve("email-data.json", args.email.as_deref())),
            load_wmn: false,
            load_sherlock: false,
        },
        Command::List | Command::Doctor => full_paths(args),
        Command::User(_) => {
            if args.no_wmn && args.no_sherlock {
                return Err("both username lists are disabled".into());
            }
            Paths {
                wmn: if args.no_wmn {
                    None
                } else {
                    Some(resolve("wmn-data.json", args.wmn.as_deref()))
                },
                sherlock: if args.no_sherlock {
                    None
                } else {
                    Some(resolve("sherlock.json", args.sherlock.as_deref()))
                },
                email: None,
                load_wmn: !args.no_wmn,
                load_sherlock: !args.no_sherlock,
            }
        }
        Command::Update
        | Command::Help
        | Command::Case { .. }
        | Command::Report
        | Command::Page(_)
        | Command::Dossier(_)
        | Command::DossierUpdate
        | Command::Web(_) => return Err("no catalog for this command".into()),
    };
    catalog::load(&paths)
}

fn full_paths(args: &Args) -> Paths {
    Paths {
        wmn: Some(resolve("wmn-data.json", args.wmn.as_deref())),
        sherlock: Some(resolve("sherlock.json", args.sherlock.as_deref())),
        email: Some(resolve("email-data.json", args.email.as_deref())),
        load_wmn: true,
        load_sherlock: true,
    }
}

fn resolve(name: &str, explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    let cwd = PathBuf::from("data").join(name);
    if cwd.exists() {
        return cwd;
    }
    if let Ok(dir) = env::var("BIRDLOCK_DATA") {
        let from_env = PathBuf::from(dir).join(name);
        if from_env.exists() {
            return from_env;
        }
    }
    let bundled = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join(name);
    if bundled.exists() {
        return bundled;
    }
    bundled
}

fn update_wmn(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("creating {}: {e}", parent.display()))?;
    }
    let status = Process::new("curl")
        .arg("--fail")
        .arg("--silent")
        .arg("--show-error")
        .arg("--location")
        .arg("--globoff")
        .arg("--max-time")
        .arg("60")
        .arg("-o")
        .arg(path)
        .arg(WMN_URL)
        .status()
        .map_err(|e| format!("curl failed to start: {e}"))?;
    if !status.success() {
        return Err(format!("download failed ({status})"));
    }
    eprintln!("updated {}", path.display());
    Ok(())
}

struct Args {
    command: Command,
    wmn: Option<PathBuf>,
    sherlock: Option<PathBuf>,
    email: Option<PathBuf>,
    sites: Vec<String>,
    filter: Option<String>,
    nsfw: bool,
    no_wmn: bool,
    no_sherlock: bool,
    proxy: Option<String>,
    timeout: u64,
    jobs: usize,
    user_agent: String,
    json: Option<PathBuf>,
    csv: Option<PathBuf>,
    txt: Option<PathBuf>,
    dump: Option<PathBuf>,
    verbose: bool,
    print_all: bool,
    color: bool,
    permute: bool,
    permute_all: bool,
    case_name: Option<String>,
    subject: Option<String>,
    out: Option<PathBuf>,
    limit: usize,
    maigret: Option<PathBuf>,
    top: Option<usize>,
    all_sites: bool,
    tags: Vec<String>,
    exclude_tags: Vec<String>,
    html: Option<PathBuf>,
    pdf: Option<PathBuf>,
    graph: Option<PathBuf>,
    xmind: Option<PathBuf>,
    md: Option<PathBuf>,
    cookies: Option<PathBuf>,
    no_parse: bool,
    no_recurse: bool,
    ai: bool,
    id_type: String,
    include_disabled: bool,
}

enum Command {
    User(Vec<String>),
    Email(Vec<String>),
    List,
    Update,
    Help,
    Case { sub: String, rest: Vec<String> },
    Report,
    Page(Vec<String>),
    Doctor,
    Dossier(Vec<String>),
    DossierUpdate,
    Web(u16),
}

impl Args {
    fn parse(raw: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut args = Args {
            command: Command::Help,
            wmn: None,
            sherlock: None,
            email: None,
            sites: Vec::new(),
            filter: None,
            nsfw: false,
            no_wmn: false,
            no_sherlock: false,
            proxy: None,
            timeout: 30,
            jobs: 20,
            user_agent: USER_AGENT.into(),
            json: None,
            csv: None,
            txt: None,
            dump: None,
            verbose: false,
            print_all: false,
            color: env::var_os("NO_COLOR").is_none(),
            permute: false,
            permute_all: false,
            case_name: None,
            subject: None,
            out: None,
            limit: 1,
            maigret: None,
            top: None,
            all_sites: false,
            tags: Vec::new(),
            exclude_tags: Vec::new(),
            html: None,
            pdf: None,
            graph: None,
            xmind: None,
            md: None,
            cookies: None,
            no_parse: false,
            no_recurse: false,
            ai: false,
            id_type: "username".into(),
            include_disabled: false,
        };
        let mut positionals = Vec::new();
        let tokens: Vec<String> = raw.collect();
        let mut i = 0;
        while i < tokens.len() {
            let token = tokens[i].clone();
            if token == "--" {
                positionals.extend(tokens[i + 1..].iter().cloned());
                break;
            }
            if let Some(rest) = token.strip_prefix("--") {
                let (flag, inline) = match rest.split_once('=') {
                    Some((flag, value)) => (flag.to_string(), Some(value.to_string())),
                    None => (rest.to_string(), None),
                };
                let mut take = |name: &str| -> Result<String, String> {
                    if let Some(value) = inline.clone() {
                        Ok(value)
                    } else {
                        i += 1;
                        tokens
                            .get(i)
                            .cloned()
                            .ok_or_else(|| format!("--{name} needs a value"))
                    }
                };
                match flag.as_str() {
                    "help" => args.command = Command::Help,
                    "wmn" => args.wmn = Some(PathBuf::from(take("wmn")?)),
                    "sherlock" => args.sherlock = Some(PathBuf::from(take("sherlock")?)),
                    "email-list" => args.email = Some(PathBuf::from(take("email-list")?)),
                    "site" => args.sites.push(take("site")?),
                    "filter" => args.filter = Some(take("filter")?),
                    "proxy" => args.proxy = Some(take("proxy")?),
                    "timeout" => {
                        args.timeout = parse_u64(&take("timeout")?, "--timeout")?;
                        if args.timeout == 0 {
                            return Err("--timeout must be at least 1".into());
                        }
                    }
                    "jobs" => {
                        args.jobs = parse_u64(&take("jobs")?, "--jobs")? as usize;
                        if args.jobs == 0 {
                            return Err("--jobs must be at least 1".into());
                        }
                    }
                    "user-agent" => args.user_agent = take("user-agent")?,
                    "json" => args.json = Some(PathBuf::from(take("json")?)),
                    "csv" => args.csv = Some(PathBuf::from(take("csv")?)),
                    "txt" => args.txt = Some(PathBuf::from(take("txt")?)),
                    "dump" => args.dump = Some(PathBuf::from(take("dump")?)),
                    "case" => args.case_name = Some(take("case")?),
                    "subject" => args.subject = Some(take("subject")?),
                    "out" => args.out = Some(PathBuf::from(take("out")?)),
                    "limit" => {
                        args.limit = parse_u64(&take("limit")?, "--limit")? as usize;
                        if args.limit == 0 {
                            return Err("--limit must be at least 1".into());
                        }
                    }
                    "nsfw" => args.nsfw = true,
                    "no-wmn" => args.no_wmn = true,
                    "no-sherlock" => args.no_sherlock = true,
                    "verbose" | "v" => args.verbose = true,
                    "print-all" => args.print_all = true,
                    "no-color" => args.color = false,
                    "permute" => args.permute = true,
                    "permute-all" => args.permute_all = true,
                    "maigret" => args.maigret = Some(PathBuf::from(take("maigret")?)),
                    "top" => {
                        args.top = Some(parse_u64(&take("top")?, "--top")? as usize);
                    }
                    "all-sites" => args.all_sites = true,
                    "tags" => args.tags = split_csv(&take("tags")?),
                    "exclude-tags" => args.exclude_tags = split_csv(&take("exclude-tags")?),
                    "html" => args.html = Some(PathBuf::from(take("html")?)),
                    "pdf" => args.pdf = Some(PathBuf::from(take("pdf")?)),
                    "graph" => args.graph = Some(PathBuf::from(take("graph")?)),
                    "xmind" => args.xmind = Some(PathBuf::from(take("xmind")?)),
                    "md" => args.md = Some(PathBuf::from(take("md")?)),
                    "cookies" => args.cookies = Some(PathBuf::from(take("cookies")?)),
                    "no-parse" => args.no_parse = true,
                    "no-recurse" => args.no_recurse = true,
                    "ai" => args.ai = true,
                    "id" => args.id_type = take("id")?,
                    "use-disabled" => args.include_disabled = true,
                    other => return Err(format!("unknown flag --{other}")),
                }
            } else if token == "-h" {
                args.command = Command::Help;
            } else if token == "-v" {
                args.verbose = true;
            } else if let Some(rest) = token.strip_prefix('-') {
                if rest.len() == 1 {
                    return Err(format!("unknown flag -{rest}"));
                }
                return Err(format!("unknown flag {token}"));
            } else {
                positionals.push(token);
            }
            i += 1;
        }

        if matches!(args.command, Command::Help) && positionals.is_empty() && env_args_were_empty()
        {
            args.command = Command::Help;
            return Ok(args);
        }
        if matches!(args.command, Command::Help) && positionals.is_empty() {
            // `--help` was set, or the user passed only flags.
            let only_help = tokens.iter().any(|t| t == "--help" || t == "-h");
            if only_help || tokens.is_empty() {
                return Ok(args);
            }
        }
        if positionals.is_empty() {
            if matches!(args.command, Command::Help) {
                return Ok(args);
            }
            return Err("pass a command or a username. Try `birdlock --help`.".into());
        }
        let command = match positionals[0].as_str() {
            "help" => Command::Help,
            "list" => Command::List,
            "update" => Command::Update,
            "user" => Command::User(positionals[1..].to_vec()),
            "email" => Command::Email(positionals[1..].to_vec()),
            "case" => Command::Case {
                sub: positionals.get(1).cloned().unwrap_or_default(),
                rest: positionals.get(2..).unwrap_or_default().to_vec(),
            },
            "report" => {
                if positionals.len() > 1 {
                    return Err(
                        "report takes no arguments. Use --out PATH to choose a file.".into(),
                    );
                }
                Command::Report
            }
            "page" => Command::Page(positionals[1..].to_vec()),
            "doctor" => {
                if positionals.len() > 1 {
                    return Err("doctor takes no arguments".into());
                }
                Command::Doctor
            }
            "dossier" => {
                if positionals.get(1).map(String::as_str) == Some("update") {
                    if positionals.len() > 2 {
                        return Err("dossier update takes no names".into());
                    }
                    Command::DossierUpdate
                } else {
                    Command::Dossier(positionals[1..].to_vec())
                }
            }
            "web" => {
                let port = match positionals.get(1) {
                    None => 5000u16,
                    Some(text) => {
                        let n = parse_u64(text, "web port")?;
                        if n == 0 || n > u16::MAX as u64 {
                            return Err("web port must be from 1 to 65535".into());
                        }
                        n as u16
                    }
                };
                if positionals.len() > 2 {
                    return Err("web takes one optional port".into());
                }
                Command::Web(port)
            }
            _ => Command::User(positionals),
        };
        if matches!(args.command, Command::Help)
            && tokens.iter().any(|t| t == "--help" || t == "-h")
        {
            args.command = Command::Help;
        } else {
            args.command = command;
        }
        match &args.command {
            Command::User(names) if names.is_empty() => Err("pass at least one username".into()),
            Command::Email(emails) if emails.is_empty() => Err("pass at least one email".into()),
            Command::Dossier(names) if names.is_empty() => {
                Err("pass at least one username. Try `birdlock dossier NAME`.".into())
            }
            _ => Ok(args),
        }
    }
}

fn env_args_were_empty() -> bool {
    env::args().skip(1).next().is_none()
}

fn parse_u64(value: &str, flag: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|_| format!("{flag} expects a number, got {value}"))
}

fn split_csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|part| part.trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

fn bundled_maigret() -> Option<PathBuf> {
    let local = resolve("maigret.json", None);
    if local.is_file() {
        return Some(local);
    }
    let sibling = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../maigret/maigret/resources/data.json");
    if sibling.is_file() {
        return Some(sibling);
    }
    None
}

fn cmd_dossier_update() -> Result<(), String> {
    let home = birdlock_home()?;
    fs::create_dir_all(&home).map_err(|e| format!("creating {}: {e}", home.display()))?;
    let dest = home.join("maigret-data.json");
    ops::force_update(&dest, &CurlClient)?;
    eprintln!("updated {}", dest.display());
    Ok(())
}

fn cmd_web(args: &Args, port: u16) -> Result<(), String> {
    let path = open_maigret_db(args, false)?;
    let client = CurlClient;
    let bind = format!("127.0.0.1:{port}");
    eprintln!("web UI at http://{bind}");
    web::serve(&WebOptions {
        bind: &bind,
        db_path: &path,
        client: &client,
    })
}

fn cmd_dossier(args: &Args, inputs: &[String]) -> Result<(), String> {
    if inputs.is_empty() {
        return Err("pass at least one username".into());
    }
    let names = if args.permute || args.permute_all {
        if inputs.len() < 2 && !args.permute_all {
            return Err("permute needs at least two usernames".into());
        }
        query::permute(inputs, args.permute_all)
    } else {
        inputs.to_vec()
    };
    if names.is_empty() {
        return Err("no usernames to search".into());
    }
    let path = open_maigret_db(args, false)?;
    let text = fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let db = MaigretDb::parse(&text)?;
    for warning in &db.warnings {
        eprintln!("birdlock: {warning}");
    }
    let cookies = match &args.cookies {
        Some(path) => {
            let text =
                fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
            ops::load_netscape_cookies(&text)
        }
        None => Vec::new(),
    };
    let top = if args.all_sites || args.top == Some(0) {
        None
    } else {
        Some(args.top.unwrap_or(500))
    };
    let opts = ScanOptions {
        timeout: Duration::from_secs(args.timeout),
        jobs: args.jobs,
        proxy: args.proxy.clone(),
        user_agent: args.user_agent.clone(),
        top,
        tags: args.tags.clone(),
        excluded_tags: args.exclude_tags.clone(),
        names: args.sites.clone(),
        include_disabled: args.include_disabled,
        parsing: !args.no_parse,
        recurse: !args.no_recurse && !args.no_parse,
        cookies,
        dump_dir: args.dump.clone(),
    };
    let roots: Vec<(String, String)> = names
        .iter()
        .map(|name| (name.clone(), args.id_type.clone()))
        .collect();
    let site_count = db
        .select(&birdlock::maigret_db::Select {
            top: opts.top,
            tags: opts.tags.clone(),
            excluded_tags: opts.excluded_tags.clone(),
            names: opts.names.clone(),
            include_disabled: opts.include_disabled,
            id_type: args.id_type.clone(),
        })
        .len();
    eprintln!(
        "searching {} {}{} across {site_count} sites from {}",
        names.len(),
        args.id_type,
        if names.len() == 1 { "" } else { "s" },
        path.display()
    );
    let hits = maigret_scan::search(&db, &roots, &opts);
    print_dossier(&hits, args.color);
    if let Some(case) = active_case(args, false)? {
        let records = dossier_records(&hits);
        case::append_all(&case, &records)?;
        eprintln!("case {} updated", case.name);
    }
    write_dossier_reports(args, &names, &hits)?;
    if args.ai {
        let markdown = dossier::markdown(&names.join(", "), &to_dossier(&hits));
        let key = env::var("OPENAI_API_KEY")
            .map_err(|_| "AI analysis needs OPENAI_API_KEY".to_string())?;
        let model = env::var("OPENAI_MODEL").unwrap_or_else(|_| "gpt-4o".into());
        let base = env::var("OPENAI_BASE_URL").unwrap_or_else(|_| "https://api.openai.com/v1".into());
        let summary = ops::ai_analyze(&key, &model, &base, &markdown, &CurlClient)?;
        println!("{summary}");
    }
    Ok(())
}

fn open_maigret_db(args: &Args, autoupdate: bool) -> Result<PathBuf, String> {
    let bundled = bundled_maigret();
    ops::resolve_db(
        args.maigret.as_deref(),
        bundled.as_deref(),
        autoupdate,
        &CurlClient,
    )
    .map_err(|err| {
        if args.maigret.is_some() {
            err
        } else {
            format!("{err}. Pass --maigret PATH or run `birdlock dossier update`.")
        }
    })
}

fn birdlock_home() -> Result<PathBuf, String> {
    if let Some(value) = env::var_os("BIRDLOCK_HOME") {
        if !value.is_empty() {
            return Ok(PathBuf::from(value));
        }
    }
    let home = env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(".birdlock"))
}

fn print_dossier(hits: &[AccountHit], color: bool) {
    let mut claimed = 0usize;
    let mut unknown = 0usize;
    for hit in hits {
        match hit.status {
            Claim::Claimed => {
                claimed += 1;
                let line = format!("[+] {}  {}", hit.site, hit.url);
                if color {
                    println!("\x1b[32m{line}\x1b[0m");
                } else {
                    println!("{line}");
                }
                for (key, value) in &hit.ids {
                    println!("    {key}: {value}");
                }
            }
            Claim::Unknown => {
                unknown += 1;
                if let Some(error) = &hit.error {
                    eprintln!("[!] {}  {error}", hit.site);
                }
            }
            Claim::Illegal | Claim::Available => {}
        }
    }
    eprintln!(
        "{claimed} claimed, {unknown} unknown, {} checked",
        hits.len()
    );
}

fn to_dossier(hits: &[AccountHit]) -> Vec<DossierHit> {
    hits.iter()
        .map(|hit| DossierHit {
            username: hit.username.clone(),
            id_type: hit.id_type.clone(),
            site: hit.site.clone(),
            url: hit.url.clone(),
            status: hit.status.as_str().into(),
            error: hit.error.clone(),
            tags: hit.tags.clone(),
            rank: hit.rank,
            ids: hit.ids.clone(),
        })
        .collect()
}

fn dossier_records(hits: &[AccountHit]) -> Vec<case::Record> {
    let claimed = hits
        .iter()
        .filter(|hit| hit.status == Claim::Claimed)
        .count();
    let mut summary = case::Record::new("dossier", &hits.first().map(|h| h.username.clone()).unwrap_or_default(), "username", "summary");
    summary.detail = format!("{claimed} claimed across {} checks", hits.len());
    let mut records = vec![summary];
    for hit in hits {
        if !matches!(hit.status, Claim::Claimed | Claim::Unknown) {
            continue;
        }
        let mut record = case::Record::new("dossier", &hit.username, &hit.id_type, hit.status.as_str());
        record.name = hit.site.clone();
        record.url = hit.url.clone();
        record.detail = hit.error.clone().unwrap_or_default();
        record.http_status = hit.http_status;
        record.category = hit.tags.join(",");
        record.sources = vec!["maigret".into()];
        record.fields = hit.ids.clone();
        records.push(record);
    }
    records
}

fn write_dossier_reports(args: &Args, names: &[String], hits: &[AccountHit]) -> Result<(), String> {
    let many = names.len() > 1;
    let grouped = if many {
        names
            .iter()
            .map(|name| {
                let rows: Vec<AccountHit> = hits
                    .iter()
                    .filter(|hit| hit.username.eq_ignore_ascii_case(name))
                    .cloned()
                    .collect();
                (name.clone(), rows)
            })
            .collect()
    } else {
        vec![(names[0].clone(), hits.to_vec())]
    };
    for (username, rows) in &grouped {
        let view = to_dossier(rows);
        write_text(args.json.as_deref(), username, many, &dossier::json(username, &view, false))?;
        write_text(args.csv.as_deref(), username, many, &dossier::csv(username, &view))?;
        write_text(args.txt.as_deref(), username, many, &dossier::txt(username, &view))?;
        write_text(args.html.as_deref(), username, many, &dossier::html(username, &view))?;
        write_text(args.md.as_deref(), username, many, &dossier::markdown(username, &view))?;
        write_text(args.graph.as_deref(), username, many, &dossier::graph(username, &view))?;
        write_bytes(args.pdf.as_deref(), username, many, &dossier::pdf(username, &view))?;
        write_bytes(args.xmind.as_deref(), username, many, &dossier::xmind(username, &view))?;
    }
    Ok(())
}

fn report_path(base: &Path, username: &str, many: bool) -> PathBuf {
    if !many {
        return base.to_path_buf();
    }
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("report");
    let ext = base.extension().and_then(|s| s.to_str()).unwrap_or("");
    let name = if ext.is_empty() {
        format!("{stem}-{username}")
    } else {
        format!("{stem}-{username}.{ext}")
    };
    match base.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(name),
        _ => PathBuf::from(name),
    }
}

fn write_text(path: Option<&Path>, username: &str, many: bool, body: &str) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    let path = report_path(path, username, many);
    fs::write(&path, body).map_err(|e| format!("writing {}: {e}", path.display()))?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

fn write_bytes(path: Option<&Path>, username: &str, many: bool, body: &[u8]) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    let path = report_path(path, username, many);
    fs::write(&path, body).map_err(|e| format!("writing {}: {e}", path.display()))?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

const HELP: &str = "\
birdlock — find accounts by username or email, and keep a case file

Usage:
  birdlock [flags] user NAME [NAME...]
  birdlock [flags] email ADDRESS [ADDRESS...]
  birdlock [flags] NAME [NAME...]
  birdlock list
  birdlock update
  birdlock case new NAME
  birdlock case use NAME
  birdlock case show [NAME]
  birdlock case note TEXT
  birdlock case list
  birdlock report
  birdlock page [URL...]
  birdlock doctor
  birdlock dossier NAME [NAME...]
  birdlock dossier update
  birdlock web [PORT]
  birdlock --help

Usernames are checked against the WhatsMyName list and the Sherlock list.
Entries that probe the same URL are merged, and a hit is kept only when both
rules agree. Emails use Blackbird's email list. A name like user{?}name is
expanded with _, -, and .

A case is a directory of evidence under ./cases (or $BIRDLOCK_CASES). With
one open, a search appends a summary and the rows worth keeping: found
accounts, disputes, block pages, and errors. Misses stay in the summary.
`page` fetches one public URL from that case and records the title, a short
description, and the links. `report` writes Markdown. `doctor` only reads,
then says what is wrong and what to try. Select a case with --case, with
$BIRDLOCK_CASE, or with `case use`.

`case`, `report`, `page`, `doctor`, `dossier`, and `web` are commands. Search
those words as usernames with `birdlock user case`.

`dossier` searches the Maigret site database (top 500 by rank, or --all-sites).
It extracts profile fields and follows discovered usernames. Reports: --html,
--pdf, --txt, --csv, --json, --md, --graph, --xmind. `dossier update` downloads
a fresh database into ~/.birdlock. `web` serves a local form on 127.0.0.1.

Flags:
  --site NAME         Check only this site. Repeat for more than one.
  --filter EXPR       Property filter, for example cat=social and name~git
  --nsfw              Include NSFW sites. They are off unless named with --site.
  --no-wmn            Skip the WhatsMyName list.
  --no-sherlock       Skip the Sherlock list.
  --permute           Permute two or more usernames, skipping the parts alone.
  --permute-all       Permute, and also keep each part on its own.
  --proxy URL         Send requests through this proxy.
  --timeout SEC       Per-request timeout. Default 30.
  --jobs N            Concurrent requests. Default 20.
  --user-agent TEXT   Override the default browser user agent.
  --json PATH         Write results as JSON.
  --csv PATH          Write results as CSV.
  --txt PATH          Write found URLs, one per line.
  --dump DIR          Save response bodies for found accounts.
  --print-all         Print and export misses, disputes, blocks, and errors.
  --verbose, -v       Print status codes, sources, metadata, and errors.
  --no-color          Plain output.
  --wmn PATH          WhatsMyName wmn-data.json
  --sherlock PATH     Sherlock data.json
  --email-list PATH   Blackbird email-data.json
  --case NAME         Use this case instead of the current one.
  --subject TEXT      Subject stored by `case new`. Defaults to the case name.
  --out PATH          Write the report here instead of the case directory.
  --limit N           How many saved URLs `page` fetches. Default 1.
  --maigret PATH      Maigret data.json. Otherwise the cache, data/maigret.json, or a sibling checkout.
  --top N             How many ranked sites `dossier` checks. Default 500. 0 means all.
  --all-sites         Check every site in the Maigret database.
  --tags LIST         Comma-separated site tags for `dossier`.
  --exclude-tags LIST Tags to leave out.
  --id TYPE           Identifier type. Default username.
  --use-disabled      Include disabled Maigret sites.
  --no-parse          Do not extract profile fields.
  --no-recurse        Do not search ids found on claimed pages.
  --cookies PATH      Netscape cookie file for `dossier`.
  --html PATH         HTML dossier.
  --pdf PATH          PDF dossier.
  --md PATH           Markdown dossier.
  --graph PATH        SVG graph as one HTML file.
  --xmind PATH        XMind 8 workbook.
  --ai                Summarize the dossier with an OpenAI-compatible API.
                      Needs OPENAI_API_KEY. Optional OPENAI_MODEL and OPENAI_BASE_URL.

list prints how many sites loaded. update downloads a fresh WhatsMyName file.
HTTP uses the system curl and checks TLS certificates.
";
