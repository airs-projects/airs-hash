use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use airs_hash::{Algorithm, Checksum, compute_reader, from_hex, to_hex, version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutputMode {
    Tagged,
    Untagged,
}

#[derive(Debug)]
struct Options {
    algorithm: Algorithm,
    files: Vec<String>,
    check: bool,
    output_mode: OutputMode,
    base64: bool,
    raw: bool,
    binary: bool,
    zero: bool,
    quiet: bool,
    status: bool,
    strict: bool,
    warn: bool,
    ignore_missing: bool,
    debug: bool,
    output: Option<PathBuf>,
}

#[derive(Debug)]
struct CheckLine {
    algorithm: Algorithm,
    digest: Vec<u8>,
    file: String,
}

#[derive(Default)]
struct CheckStats {
    valid: usize,
    failed: usize,
    missing: usize,
    invalid: usize,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("airs-cksum: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let options = parse_args(env::args().skip(1))?;

    if options.check {
        return check_inputs(&options);
    }

    if options.raw && options.files.len() > 1 {
        return Err("--raw may only be used with a single file".to_string());
    }

    if options.debug {
        eprintln!(
            "airs-cksum: using {} implementation",
            options.algorithm.digest_name()
        );
    }

    let files = if options.files.is_empty() {
        vec!["-".to_string()]
    } else {
        options.files.clone()
    };

    if let Some(output) = &options.output {
        if files
            .iter()
            .filter(|file| file.as_str() != "-")
            .any(|file| same_path(Path::new(file), output))
        {
            return Err(format!(
                "output file is also an input file: {}",
                output.display()
            ));
        }
    }

    let mut writer: Box<dyn Write> = match &options.output {
        Some(output) => Box::new(
            File::create(output).map_err(|error| format!("{}: {error}", output.display()))?,
        ),
        None => Box::new(io::stdout().lock()),
    };

    for file in files {
        let checksum = compute_input(&file, options.algorithm)?;
        let Checksum::Modern(digest) = checksum;

        if options.raw {
            writer
                .write_all(&digest)
                .map_err(|error| format!("failed to write raw digest: {error}"))?;
            continue;
        }

        let encoded = encode_digest(&digest, options.base64);
        let name = display_name(&file);
        match options.output_mode {
            OutputMode::Tagged => {
                write!(
                    writer,
                    "{} ({}) = {}",
                    options.algorithm.digest_name(),
                    escape_file_name(&name, options.zero),
                    encoded
                )
            }
            OutputMode::Untagged => {
                let flag = if options.binary { '*' } else { ' ' };
                write!(
                    writer,
                    "{} {}{}",
                    encoded,
                    flag,
                    escape_file_name(&name, options.zero)
                )
            }
        }
        .map_err(|error| format!("failed to write checksum: {error}"))?;

        write_line_end(&mut writer, options.zero)?;
    }

    Ok(())
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
    let mut algorithm_name = "sha256".to_string();
    let mut files = Vec::new();
    let mut check = false;
    let mut output_mode = OutputMode::Tagged;
    let mut base64 = false;
    let mut raw = false;
    let mut binary = true;
    let mut text = false;
    let mut zero = false;
    let mut quiet = false;
    let mut status = false;
    let mut strict = false;
    let mut warn = false;
    let mut ignore_missing = false;
    let mut debug = false;
    let mut output = None;
    let mut length = None;
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "--version" => {
                println!("airs-cksum {}", version());
                std::process::exit(0);
            }
            "-a" | "--algorithm" => {
                let value = args
                    .next()
                    .ok_or_else(|| "option '--algorithm' requires an argument".to_string())?;
                algorithm_name = value;
            }
            "-l" | "--length" => {
                let value = args
                    .next()
                    .ok_or_else(|| "option '--length' requires an argument".to_string())?;
                length = Some(parse_length(&value)?);
            }
            "-c" | "--check" => check = true,
            "-b" | "--binary" => {
                binary = true;
                text = false;
            }
            "-t" | "--text" => {
                binary = false;
                text = true;
            }
            "-z" | "--zero" => zero = true,
            "-w" | "--warn" => warn = true,
            "--base64" => base64 = true,
            "--raw" => raw = true,
            "--tag" => output_mode = OutputMode::Tagged,
            "--untagged" => output_mode = OutputMode::Untagged,
            "--quiet" => quiet = true,
            "--status" => status = true,
            "--strict" => strict = true,
            "--ignore-missing" => ignore_missing = true,
            "--debug" => debug = true,
            "-o" | "--output" => {
                let value = args
                    .next()
                    .ok_or_else(|| "option '--output' requires an argument".to_string())?;
                output = Some(parse_output_path(&value)?);
            }
            _ if arg.starts_with("--algorithm=") => {
                let value = arg.trim_start_matches("--algorithm=");
                algorithm_name = value.to_string();
            }
            _ if arg.starts_with("--length=") => {
                let value = arg.trim_start_matches("--length=");
                length = Some(parse_length(value)?);
            }
            _ if arg.starts_with("--output=") => {
                let value = arg.trim_start_matches("--output=");
                output = Some(parse_output_path(value)?);
            }
            _ if arg.starts_with('-') && arg != "-" => {
                return Err(format!("unrecognized option '{arg}'"));
            }
            _ => files.push(arg),
        }
    }

    if output_mode == OutputMode::Tagged && text {
        return Err("--tag does not support --text".to_string());
    }
    if check && raw {
        return Err("--raw is not supported with --check".to_string());
    }
    if check && zero {
        return Err("--zero output is not supported with --check".to_string());
    }
    if check && output.is_some() {
        return Err("--output is not supported with --check".to_string());
    }

    let algorithm = Algorithm::parse(&algorithm_name, length)?;

    Ok(Options {
        algorithm,
        files,
        check,
        output_mode,
        base64,
        raw,
        binary,
        zero,
        quiet,
        status,
        strict,
        warn,
        ignore_missing,
        debug,
        output,
    })
}

fn check_inputs(options: &Options) -> Result<(), String> {
    let files = if options.files.is_empty() {
        vec!["-".to_string()]
    } else {
        options.files.clone()
    };

    let mut stats = CheckStats::default();
    for file in files {
        if file == "-" {
            let stdin = io::stdin();
            check_reader(stdin.lock(), options, &mut stats)?;
        } else {
            let input = File::open(&file).map_err(|error| format!("{file}: {error}"))?;
            check_reader(BufReader::new(input), options, &mut stats)?;
        }
    }

    if !options.status {
        if stats.failed > 0 {
            eprintln!(
                "airs-cksum: WARNING: {} computed checksum did NOT match",
                stats.failed
            );
        }
        if stats.invalid > 0 && (options.warn || options.strict) {
            eprintln!(
                "airs-cksum: WARNING: {} improperly formatted checksum line(s)",
                stats.invalid
            );
        }
    }

    if stats.valid == 0
        || stats.failed > 0
        || stats.missing > 0
        || (options.strict && stats.invalid > 0)
    {
        return Err("checksum verification failed".to_string());
    }

    Ok(())
}

fn check_reader(
    reader: impl BufRead,
    options: &Options,
    stats: &mut CheckStats,
) -> Result<(), String> {
    for line in reader.lines() {
        let line = line.map_err(|error| format!("failed to read checksum line: {error}"))?;
        match parse_check_line(&line, options.algorithm) {
            Some(check_line) => {
                stats.valid += 1;
                match compute_input(&check_line.file, check_line.algorithm) {
                    Ok(Checksum::Modern(actual)) if actual == check_line.digest => {
                        if !options.quiet && !options.status {
                            println!("{}: OK", check_line.file);
                        }
                    }
                    Ok(_) => {
                        stats.failed += 1;
                        if !options.status {
                            println!("{}: FAILED", check_line.file);
                        }
                    }
                    Err(error) => {
                        if is_missing_error(&error) && options.ignore_missing {
                            stats.valid -= 1;
                            continue;
                        }
                        stats.missing += 1;
                        if !options.status {
                            eprintln!("airs-cksum: {}: {error}", check_line.file);
                            println!("{}: FAILED open or read", check_line.file);
                        }
                    }
                }
            }
            None => {
                stats.invalid += 1;
                if options.warn && !options.status {
                    eprintln!("airs-cksum: improperly formatted checksum line: {line}");
                }
            }
        }
    }

    Ok(())
}

fn parse_check_line(line: &str, fallback_algorithm: Algorithm) -> Option<CheckLine> {
    parse_tagged_line(line).or_else(|| parse_untagged_line(line, fallback_algorithm))
}

fn parse_tagged_line(line: &str) -> Option<CheckLine> {
    let open = line.find(" (")?;
    let close = line.rfind(") = ")?;
    if close <= open + 2 {
        return None;
    }

    let algorithm = Algorithm::from_digest_name(&line[..open])?;
    let file = unescape_file_name(&line[open + 2..close]);
    let digest_text = &line[close + 4..];
    let digest = decode_digest(digest_text)?;

    Some(CheckLine {
        algorithm,
        digest,
        file,
    })
}

fn parse_untagged_line(line: &str, algorithm: Algorithm) -> Option<CheckLine> {
    let split = line.find(char::is_whitespace)?;
    let digest = decode_digest(&line[..split])?;
    let rest = &line[split + 1..];
    let file = match rest.chars().next()? {
        '*' | ' ' => &rest[1..],
        _ => rest,
    };

    Some(CheckLine {
        algorithm,
        digest,
        file: unescape_file_name(file),
    })
}

fn compute_input(file: &str, algorithm: Algorithm) -> Result<Checksum, String> {
    if file == "-" {
        let stdin = io::stdin();
        let handle = stdin.lock();
        compute_reader(algorithm, handle).map_err(|error| format!("standard input: {error}"))
    } else {
        let input = File::open(file).map_err(|error| format!("{file}: {error}"))?;
        compute_reader(algorithm, input).map_err(|error| format!("{file}: {error}"))
    }
}

fn encode_digest(digest: &[u8], use_base64: bool) -> String {
    if use_base64 {
        BASE64.encode(digest)
    } else {
        to_hex(digest)
    }
}

fn decode_digest(text: &str) -> Option<Vec<u8>> {
    from_hex(text).or_else(|| BASE64.decode(text).ok())
}

fn escape_file_name(file: &str, zero: bool) -> String {
    if zero {
        return file.to_string();
    }

    file.chars()
        .flat_map(|char| match char {
            '\\' => "\\\\".chars().collect::<Vec<_>>(),
            '\n' => "\\n".chars().collect::<Vec<_>>(),
            '\r' => "\\r".chars().collect::<Vec<_>>(),
            _ => vec![char],
        })
        .collect()
}

fn unescape_file_name(file: &str) -> String {
    let Some(text) = file.strip_prefix('\\') else {
        return file.to_string();
    };

    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars();

    while let Some(char) = chars.next() {
        if char != '\\' {
            output.push(char);
            continue;
        }

        match chars.next() {
            Some('n') => output.push('\n'),
            Some('r') => output.push('\r'),
            Some('\\') => output.push('\\'),
            Some(other) => {
                output.push('\\');
                output.push(other);
            }
            None => output.push('\\'),
        }
    }

    output
}

fn display_name(file: &str) -> String {
    if file == "-" {
        return "-".to_string();
    }

    PathBuf::from(file).display().to_string()
}

fn write_line_end(writer: &mut dyn Write, zero: bool) -> Result<(), String> {
    if zero {
        writer
            .write_all(&[0])
            .map_err(|error| format!("failed to write checksum: {error}"))
    } else {
        writeln!(writer).map_err(|error| format!("failed to write checksum: {error}"))
    }
}

fn parse_length(value: &str) -> Result<u16, String> {
    value
        .parse()
        .map_err(|_| format!("invalid digest length: {value}"))
}

fn parse_output_path(value: &str) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err("option '--output' requires a non-empty argument".to_string());
    }
    Ok(PathBuf::from(value))
}

fn same_path(left: &Path, right: &Path) -> bool {
    absolute_path(left) == absolute_path(right)
}

fn absolute_path(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(path)
        }
    })
}

fn is_missing_error(error: &str) -> bool {
    error.contains("No such file")
        || error.contains("cannot find the file")
        || error.contains("系统找不到指定的文件")
}

fn print_usage() {
    println!("Usage: airs-cksum [OPTION]... [FILE]...");
    println!("Print or verify SHA256, XXH64, and BLAKE3 checksums.");
    println!();
    println!("  -a, --algorithm=TYPE   select TYPE: sha256 (default), xxh64, blake3");
    println!("  -c, --check            read checksum files and verify them");
    println!("      --tag              create BSD-style tagged output (default)");
    println!("      --untagged         create sha256sum-style output");
    println!("      --base64           emit base64 digest output");
    println!("      --raw              emit raw digest bytes for one input");
    println!("  -b, --binary           use binary marker with --untagged");
    println!("  -t, --text             use text marker with --untagged");
    println!("      --quiet            do not print OK for successful checks");
    println!("      --status           no check output; use the exit status");
    println!("      --strict           exit nonzero for malformed checksum lines");
    println!("  -w, --warn             warn about malformed checksum lines");
    println!("      --ignore-missing   ignore missing files while checking");
    println!("  -z, --zero             end output lines with NUL, not newline");
    println!("      --debug            print implementation details to stderr");
    println!("  -o, --output=FILE      write output to FILE instead of stdout");
    println!("      --help             display this help and exit");
    println!("      --version          output version information and exit");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_sha256_tagged_output() {
        let options = parse_args(Vec::<String>::new()).unwrap();
        assert_eq!(options.algorithm, Algorithm::Sha256);
        assert_eq!(options.output_mode, OutputMode::Tagged);
    }

    #[test]
    fn parses_xxh64_algorithm() {
        let options = parse_args(["-a".to_string(), "xxh64".to_string()]).unwrap();
        assert_eq!(options.algorithm, Algorithm::Xxh64);
    }

    #[test]
    fn parses_blake3_algorithm() {
        let options = parse_args(["-a".to_string(), "blake3".to_string()]).unwrap();
        assert_eq!(options.algorithm, Algorithm::Blake3);
    }

    #[test]
    fn parses_output_file() {
        let options = parse_args([
            "-a".to_string(),
            "blake3".to_string(),
            "-o".to_string(),
            "BLAKE3SUMS".to_string(),
        ])
        .unwrap();

        assert_eq!(options.output, Some(PathBuf::from("BLAKE3SUMS")));
    }

    #[test]
    fn rejects_output_with_check_mode() {
        assert!(parse_args(["--check".to_string(), "--output=result.txt".to_string(),]).is_err());
    }

    #[test]
    fn rejects_unsupported_algorithm() {
        assert!(parse_args(["-a".to_string(), "md5".to_string()]).is_err());
    }

    #[test]
    fn parses_tagged_check_line() {
        let line =
            "SHA256 (file.txt) = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let parsed = parse_check_line(line, Algorithm::Sha256).unwrap();
        assert_eq!(parsed.algorithm, Algorithm::Sha256);
        assert_eq!(parsed.file, "file.txt");
        assert_eq!(parsed.digest.len(), 32);
    }

    #[test]
    fn parses_blake3_tagged_check_line() {
        let line =
            "BLAKE3 (file.txt) = 6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";
        let parsed = parse_check_line(line, Algorithm::Sha256).unwrap();
        assert_eq!(parsed.algorithm, Algorithm::Blake3);
        assert_eq!(parsed.file, "file.txt");
        assert_eq!(parsed.digest.len(), 32);
    }

    #[test]
    fn keeps_unescaped_windows_backslash_paths() {
        let line = "XXH64 (bin\\x64\\nvngx_dlss.dll) = ab3e5b572f3b01d9";
        let parsed = parse_check_line(line, Algorithm::Xxh64).unwrap();
        assert_eq!(parsed.file, "bin\\x64\\nvngx_dlss.dll");
    }

    #[test]
    fn parses_untagged_xxh64_check_line() {
        let parsed = parse_check_line("ab3e5b572f3b01d9 *file.txt", Algorithm::Xxh64).unwrap();
        assert_eq!(parsed.algorithm, Algorithm::Xxh64);
        assert_eq!(parsed.file, "file.txt");
        assert_eq!(parsed.digest.len(), 8);
    }
}
