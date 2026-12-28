//! Stands in for `gpgsm` when git signs or checks a commit with a certificate.
//!
//! Only what git uses is done here, and everything else is left to the real
//! `gpgsm`. Unlike that, this never fetches or trusts anything by itself.

use super::gpg::{BAD_SIGNATURE, FAILURE, Options, leave_to, read_input, report};
use crate::messages::printable;
use crate::smime::{find_signing, now, signer, trusted};
use crate::{activity, prompt};
use anyhow::{Context as _, Result, anyhow, bail};
use km_platform::paths::Paths;
use km_x509::cms::{Placement, Signature, Verdict, mail, sign as sign_message, to_armor, verify};
use km_x509::store::PrivatePart;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

/// First argument that selects this mode.
pub const COMMAND: &str = "gpgsm-program";

fn sign(options: &Options, paths: &Paths) -> Result<ExitCode> {
    if !options.armor {
        bail!("only signatures as text are supported; add --armor");
    }
    if !options.files.iter().all(|file| file == Path::new("-")) {
        bail!("only standard input can be signed");
    }
    let query = options
        .key
        .as_deref()
        .context("name the certificate with --local-user; git takes it from user.signingkey")?;
    let own = find_signing(paths, query)?;
    let certificate = &own.certificate;
    let time = now();
    if !certificate.is_valid_at(time) {
        // Nobody would accept it.
        bail!("the certificate `{}` is not valid now", own.name);
    }
    let data = read_input()?;
    let passphrase = match own.private {
        PrivatePart::Encrypted if options.batch => bail!("the key needs a passphrase"),
        PrivatePart::Encrypted => Some(prompt::passphrase(&own.name)?),
        PrivatePart::Missing | PrivatePart::Unencrypted => None,
    };
    let signer = signer(paths, &own.name, passphrase.as_ref())?;
    let signature = to_armor(&sign_message(&signer, &data, Placement::Detached, time)?);
    io::stdout().write_all(signature.as_bytes())?;
    io::stdout().flush()?;
    let line = format!(
        "SIG_CREATED D {} {} 00 {time} {}",
        key_number(&certificate.algorithm),
        signer.gpg_hash(),
        certificate.fingerprint()
    );
    report(options.status, &line)?;
    activity::record(paths, "Signed for git with a certificate", &own.name);
    Ok(ExitCode::SUCCESS)
}

/// Number of an algorithm in the lines of `gpg`, which has none for ML-DSA.
fn key_number(algorithm: &str) -> u8 {
    match algorithm {
        name if name.starts_with("RSA") => 1,
        name if name.starts_with("ECDSA") => 19,
        _ => 0,
    }
}

/// The result of one signature: lines in the words of `gpgsm`, a sentence, and
/// the exit code.
fn describe(signature: &Signature) -> (String, String, u8) {
    let mut lines = String::from("NEWSIG\n");
    let Some(certificate) = &signature.certificate else {
        let time = signature.time.unwrap_or(0);
        let _ = write!(lines, "ERRSIG 0 0 0 00 {time} 9");
        let text = "Cannot check the signature, its certificate is missing";
        return (lines, text.to_owned(), FAILURE);
    };
    let fingerprint = certificate.fingerprint();
    let name = printable(&certificate.name);
    let (word, trust, text, code) = match &signature.verdict {
        Verdict::Trusted => (
            "GOODSIG",
            Some("FULLY 0 chain"),
            format!("Good signature from \"{name}\""),
            0,
        ),
        // Anyone can make a certificate with any name. Git would take the exit
        // code 0 as proof.
        Verdict::UnknownSigner => (
            "GOODSIG",
            Some("UNDEFINED 0 chain"),
            format!("No authority that you trust vouches for \"{name}\""),
            FAILURE,
        ),
        Verdict::Expired { when_signed } => (
            "EXPKEYSIG",
            None,
            format!("The certificate of \"{name}\" has expired"),
            if *when_signed { 0 } else { BAD_SIGNATURE },
        ),
        Verdict::Revoked(reason) => (
            "REVKEYSIG",
            Some("NEVER 0 chain"),
            format!("Signature from \"{name}\", but {}", printable(reason)),
            BAD_SIGNATURE,
        ),
        Verdict::Invalid(reason) => (
            "BADSIG",
            None,
            format!("BAD signature from \"{name}\": {reason}"),
            BAD_SIGNATURE,
        ),
    };
    let _ = writeln!(lines, "{word} {fingerprint} {name}");
    if word != "BADSIG" {
        let time = signature.time.unwrap_or(0);
        let _ = writeln!(
            lines,
            "VALIDSIG {fingerprint} {} {time} {} 0 0 {} 0 00 {fingerprint}",
            crate::dates::format(time),
            certificate.not_after,
            key_number(&certificate.algorithm),
        );
    }
    if let Some(trust) = trust {
        let _ = writeln!(lines, "TRUST_{trust}");
    }
    (lines, text, code)
}

fn check(options: &Options, paths: &Paths) -> Result<ExitCode> {
    let [signature_file, data_file] = &options.files[..] else {
        bail!("--verify needs the signature and the signed file");
    };
    let read = |file: &Path| {
        std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))
    };
    let signature = mail::read(&read(signature_file)?)?;
    let data = if data_file == Path::new("-") {
        read_input()?
    } else {
        read(data_file)?
    };
    let signed = verify(
        &signature.message,
        Some(&data),
        &trusted(paths, &[], &[])?,
        now(),
    )?;
    // Git reads only one result, so several could hide a wrong one.
    let [signature] = &signed.signatures[..] else {
        bail!("there must be exactly one signature");
    };
    let (lines, text, code) = describe(signature);
    report(options.status, &lines)?;
    eprintln!("km-gpgsm: {}", printable(&text));
    if let Some(certificate) = &signature.certificate {
        eprintln!("km-gpgsm: certificate {}", certificate.fingerprint());
    }
    Ok(ExitCode::from(code))
}

pub fn run(arguments: impl Iterator<Item = OsString>) -> ExitCode {
    let run = || -> Result<ExitCode> {
        let arguments: Vec<_> = arguments.collect();
        let paths = Paths::for_user()?;
        let options = match Options::parse(&arguments) {
            Ok(options) => options,
            Err(error) => return leave_to("gpgsm", &arguments, &paths, error),
        };
        if options.version {
            println!("km-gpgsm {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        } else if options.verify {
            check(&options, &paths)
        } else if options.detach {
            sign(&options, &paths)
        } else {
            let reason = anyhow!("only --detach-sign and --verify are supported");
            leave_to("gpgsm", &arguments, &paths, reason)
        }
    };
    run().unwrap_or_else(|error| {
        super::print_error("km-gpgsm", &error);
        ExitCode::from(FAILURE)
    })
}
