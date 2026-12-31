//! Stands in for `gpgsm` when git signs or checks a commit with a certificate.
//!
//! Only what git uses is done here, and everything else is left to the real
//! `gpgsm`. Unlike that, this never fetches or trusts anything by itself.

use super::gpg::{
    Action, BAD_SIGNATURE, FAILURE, Options, leave_to, read_file, read_input, report,
};
use crate::activity;
use crate::messages::{printable, tell, write_stdout};
use crate::prompt::{self, KeyUse, Subject};
use crate::smime::{check_signer, find_signing, now, signer, stored, trusted};
use anyhow::{Result, anyhow, bail};
use km_agent::policy::Purpose;
use km_platform::paths::Paths;
use km_x509::cms::{Placement, Signature, Verdict, mail, sign as sign_message, to_armor, verify};
use km_x509::store::PrivatePart;
use km_x509::weak::Weak;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

/// First argument that selects this mode.
pub const COMMAND: &str = "gpgsm-program";

/// Whether this can mean one of the certificates here. If not, the real `gpgsm` may
/// have it.
fn is_here(paths: &Paths, query: &str) -> Result<bool> {
    let digits = query.replace(':', "").to_ascii_uppercase();
    let own = stored(paths)?.into_iter();
    let mut own = own.filter(|own| own.private != PrivatePart::Missing);
    Ok(own.any(|own| {
        let certificate = &own.certificate;
        let mut emails = certificate.emails.iter();
        own.name == query
            || (digits.len() >= 8 && certificate.fingerprint().starts_with(&digits))
            || emails.any(|email| email.eq_ignore_ascii_case(query))
    }))
}

fn sign(options: &Options, arguments: &[OsString], paths: &Paths) -> Result<ExitCode> {
    // Before anything is read, so that the other program gets all of it.
    let Some(query) = options.key.as_deref() else {
        let reason = "name the certificate with --local-user; git takes it from user.signingkey";
        return leave_to("gpgsm", arguments, paths, anyhow!(reason));
    };
    if !is_here(paths, query)? {
        let reason = anyhow!(
            "there is no certificate of yours named `{}`",
            printable(query)
        );
        return leave_to("gpgsm", arguments, paths, reason);
    }
    if !options.armor {
        bail!("only signatures as text are supported; add --armor");
    }
    if !options.files.iter().all(|file| file == Path::new("-")) {
        bail!("only standard input can be signed");
    }
    let own = find_signing(paths, query)?;
    check_signer(paths, &own.name)?;
    let data = read_input()?;
    let passphrase = match own.private {
        PrivatePart::Encrypted if options.batch => bail!("the key needs a passphrase"),
        PrivatePart::Encrypted => Some(prompt::passphrase(KeyUse {
            subject: Subject::Certificate,
            name: own.name.clone(),
            fingerprint: own.certificate.fingerprint(),
            purpose: Purpose::Signature("git".to_owned()),
        })?),
        PrivatePart::Missing | PrivatePart::Unencrypted => None,
    };
    let signer = signer(paths, &own.name, passphrase.as_ref())?;
    let time = now();
    let signature = to_armor(&sign_message(&signer, &data, Placement::Detached, time)?);
    io::stdout().write_all(signature.as_bytes())?;
    io::stdout().flush()?;
    let hash = signer.gpg_hash();
    // Older versions of git find the second line only after another one.
    let lines = format!(
        "BEGIN_SIGNING H{hash}\nSIG_CREATED D {} {hash} 00 {time} {}",
        key_number(&own.certificate.algorithm),
        own.certificate.fingerprint()
    );
    report(options.status, &lines)?;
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

fn check(options: &Options, arguments: &[OsString], paths: &Paths) -> Result<ExitCode> {
    let [signature_file, data_file] = &options.files[..] else {
        let reason = anyhow!("--verify needs the signature and the signed file");
        return leave_to("gpgsm", arguments, paths, reason);
    };
    let is_input = |file: &Path| file == Path::new("-");
    if is_input(signature_file) && is_input(data_file) {
        bail!("only one of the two files can be standard input");
    }
    // Each is read once, since it can be a pipe.
    let read = |file: &Path| {
        if is_input(file) {
            read_input()
        } else {
            read_file(file)
        }
    };
    let signature = mail::read(&read(signature_file)?)?;
    let data = read(data_file)?;
    let trusted = trusted(paths, &[], &[])?;
    if let Some(problem) = &trusted.system_problem {
        tell(&format!("km-gpgsm: {problem}"));
    }
    let signed = verify(
        &signature.message,
        Some(&data),
        &trusted,
        now(),
        // Git has no way to ask the user about one commit.
        Weak::NONE,
    )?;
    // Git reads only one result, so several could hide a wrong one.
    let [signature] = &signed.signatures[..] else {
        bail!("there must be exactly one signature");
    };
    let (lines, text, code) = describe(signature);
    report(options.status, &lines)?;
    tell(&format!("km-gpgsm: {}", printable(&text)));
    if let Some(certificate) = &signature.certificate {
        tell(&format!(
            "km-gpgsm: certificate {}",
            certificate.fingerprint()
        ));
    }
    Ok(ExitCode::from(code))
}

pub fn run(arguments: impl Iterator<Item = OsString>) -> ExitCode {
    let run = || -> Result<ExitCode> {
        let arguments: Vec<_> = arguments.collect();
        let paths = Paths::for_user()?;
        let understood =
            Options::parse(&arguments).and_then(|options| Ok((options.basic_action()?, options)));
        let (action, options) = match understood {
            Ok(understood) => understood,
            Err(error) => return leave_to("gpgsm", &arguments, &paths, error),
        };
        match action {
            Action::Version => {
                write_stdout(concat!("km-gpgsm ", env!("CARGO_PKG_VERSION"), "\n").as_bytes())?;
                Ok(ExitCode::SUCCESS)
            }
            Action::Verify => check(&options, &arguments, &paths),
            _ => sign(&options, &arguments, &paths),
        }
    };
    run().unwrap_or_else(|error| {
        super::print_error("km-gpgsm", &error);
        ExitCode::from(FAILURE)
    })
}
