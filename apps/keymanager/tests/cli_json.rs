//! Fixes the fields of the JSON output, which scripts rely on.
//!
//! What needs a card, a server or an agent is in the tests for these. The rules for
//! all commands are in `src/cli/rows.rs`.
// Programs that tests start belong in no log.
#![allow(
    clippy::disallowed_methods,
    reason = "only code of the application is checked"
)]
// Only tests call these helpers, and a panic there names the line that failed.
#![expect(clippy::unwrap_used, reason = "a failed test helper should panic")]

use km_testkit::{have_tools, isolated, json_fields};
use serde_json::Value;

/// What several commands print.
const PARTS: &[(&str, &str)] = &[
    (
        "STORED",
        "{acme acme_problem certificateCERTIFICATE kind name private_key renewal_due request \
         revoked}",
    ),
    (
        "SIGNATURE",
        "{by_gnupg created key needs_sha1 outcome outdated summary trust trusted \
         verified}",
    ),
    (
        "CERTIFICATE",
        "{algorithm authority common_name expires fingerprint issuer names outdated \
         path_length revocation_lists self_signed serial signature_algorithm \
         signature_strength starts strength subject usages}",
    ),
    (
        "SSH_CERT",
        "{algorithm authority authority_fingerprint critical_options{} expires \
         extensions file fingerprint id kind outcome principals serial starts status \
         strength trusted verified}",
    ),
    (
        "SSH_KEY",
        "{algorithm comment fingerprint name old_format outdated private_key \
         public_key security_key strength}",
    ),
    (
        "PGP_KEY",
        "{algorithm card created expires fingerprint names[{name revoked}] outdated \
         own private_key revocation revoked_by status strength subkeys[{algorithm card \
         created encrypts expires fingerprint logs_in revoked signs strength}] \
         version}",
    ),
    (
        "CONTACT",
        "{addresses keys[{added allowed_signer fingerprint kind public_key source \
         trust}] name}",
    ),
];

/// Commands in their order, each with the fields that it prints. After `>` is a file
/// for the output of a command as people see it.
const WITHOUT_TOOLS: &str = "\
algorithms
    [{default id name note purpose strength}]
log show
    an empty list
settings list
    [{default description name own value values}]
settings get appearance.font_size
    {default description name own value values}
settings set appearance.font_size 15
    {default description name own value values}
settings unset appearance.font_size
    {default description name own value values}
settings path
    {file}
ssh generate id --algorithm ed25519 --no-passphrase
    SSH_KEY
ssh list
    [SSH_KEY]
ssh passwd id --new-passphrase-file pw
    nothing
ssh export id
    {text}
ssh config show
    {text}
ssh config add-host web hostname=127.0.0.1 --save
    {backup diff saved}
ssh config nix
    {text}
ssh config backups
    an empty list
ssh host list
    [{file host host_name missing_keys port user}]
pgp generate Me_<me@example.org> --algorithm gnupg-compatible --no-passphrase
    PGP_KEY
pgp list
    [PGP_KEY]
pgp show me@
    PGP_KEY
pgp expire me@ --expires 3y
    PGP_KEY
pgp add-login me@
    PGP_KEY
pgp export me@ --ssh
    {text}
pgp export me@ > me.asc
pgp import me.asc
    [PGP_KEY]
sign letter --key me@ -o letter.sig
    {by_gnupg file outdated signatures}
verify letter.sig letter
    {file outcome signatures[SIGNATURE] trusted verified}
encrypt letter -r me@ -o letter.pgp
    {by_gnupg file outdated signatures}
encrypt letter -r me@ --sign me@ -o signed.pgp
    {by_gnupg file outdated signatures}
decrypt signed.pgp -o opened
    {by_gnupg file outdated signatures[SIGNATURE]}
age generate mine --no-passphrase
    {algorithm name private_key public_key strength}
age list
    [{algorithm name private_key public_key strength}]
age export mine
    {text}
age passwd mine --new-passphrase-file pw
    nothing
age encrypt letter -r mine -o letter.age
    {file}
age decrypt letter.age --passphrase-file pw -o opened.age
    {file}
minisign generate mini --no-passphrase
    {algorithm id name private_key public_key strength}
minisign list
    [{algorithm id name private_key public_key strength}]
minisign export mini
    {text}
minisign sign letter --key mini
    {file}
minisign verify letter.minisig letter
    {file outcome signatures[SIGNATURE] trusted verified}
release sign rel/app --minisign-key mini
    {files}
release verify rel
    {files[{file state}] outcome signatures[SIGNATURE] trusted verified}
cert authority generate root --no-passphrase
    STORED
cert issue web --issuer root --for www.example.org --no-passphrase
    STORED
cert issue mail --issuer root --for me@example.org --usage email --algorithm ecdsa-p256 --no-passphrase
    STORED
cert list
    [STORED]
cert show web
    STORED
cert export web > web.pem
cert inspect web.pem
    [{algorithm authority common_name expires fingerprint issuer names outdated path_length revocation_lists self_signed serial signature_algorithm signature_strength starts strength subject type usages}]
cert verify web.pem
    {chain[{fingerprint problems revocation subject}] missing_issuer outcome outdated trusted trusted_by verified}
cert request asked --for asked.example.org --no-passphrase
    {text}
cert show asked
    {acme acme_problem certificate kind name private_key renewal_due request{algorithm authority common_name fingerprint names signature_valid strength subject usages} revoked}
cert request asked2 --for asked.example.org --no-passphrase > asked.csr
cert inspect asked.csr
    [{algorithm authority common_name fingerprint names signature_valid strength subject type usages}]
cert sign-request signed asked.csr --issuer root
    {text}
cert revoke web --yes
    {text}
cert show web
    {acme acme_problem certificateCERTIFICATE kind name private_key renewal_due request revoked{reason serial subject time}}
cert crl root > root.crl
cert inspect root.crl
    [{created expires fingerprint issuer number revoked[{reason serial time}] signature_algorithm signature_strength type}]
cert acme list
    an empty list
smime sign letter --certificate mail -o letter.p7s
    {file outdated signatures}
smime verify letter.p7s letter
    {file outcome signatures[{authority created emails fingerprint issuer outcome outdated revocation signer summary trusted trusted_by verified warning}] trusted verified}
smime encrypt letter -r mail -o letter.p7m
    {file outdated signatures}
smime decrypt letter.p7m -o opened.p7m
    {file outdated signatures}
smime export mail --password-file pw -o mail.p12
    {file outdated signatures}
smime import mail2 mail.p12 --password-file pw --no-passphrase
    STORED
timestamp request letter -o letter.tsq
    {file}
contacts add Anna --address anna@example.org
    {addresses keys name}
contacts import Anna me.asc
    CONTACT
contacts list
    [CONTACT]
contacts trust Anna --yes
    CONTACT
contacts export Anna
    {text}
contacts reject Anna --yes
    CONTACT
keys health
    [{area check command problem severity solution subject}]
keys rotations
    an empty list
backup create -o b --passphrase-file pw
    {count file passphrase shares size skipped}
backup inspect b --passphrase-file pw
    {created files[{file folder mode sha256 size}]}
backup test b --passphrase-file pw
    {created files[{file state}] not_in_backup}
backup restore b --to restored --passphrase-file pw
    {combined copies kept newer notes skipped unchanged written}
backup passphrase
    {passphrase}
backup split 2/3 --passphrase-file pw
    {file shares[{number set text threshold}]}
backup paper --ssh id -o paper.html
    {file}
backup explain
    {text}
agent env
    {socket}
log show
    [{action subject time type}]
pgp revoke me@ --yes
    PGP_KEY
";

const TRUST: &str = "\
cert authority generate root --no-passphrase
    STORED
cert export root > root.pem
cert delete root --yes
    nothing
cert import theirs root.pem
    STORED
cert trust theirs --yes
    {algorithm expires fingerprint name subject}
cert trusted
    [{algorithm expires fingerprint name subject}]
cert distrust theirs --yes
    nothing
";

const WITH_OPENSSH: &str = "\
health
    [{name post_quantum version}]
ssh generate id --algorithm ed25519 --no-passphrase
    SSH_KEY
ssh generate new --algorithm ed25519 --no-passphrase
    SSH_KEY
ssh config add-host web hostname=127.0.0.1 port=1 --save
    {backup diff saved}
ssh host test web
    {host_key key_exchange known_keys messages outcome post_quantum}
ssh host known-keys web
    an empty list
sign letter --ssh-key id -o letter.sig
    {by_gnupg file outdated signatures}
ssh-ca generate ca --algorithm ed25519 --no-passphrase
    {algorithm fingerprint name private_key public_key strength}
ssh-ca list
    [{algorithm fingerprint name private_key public_key strength}]
ssh-ca user ca --key id --principal me -o id-cert.pub
    SSH_CERT
ssh-ca host ca --key id --name web.example.org -o host-cert.pub
    SSH_CERT
ssh-ca issued ca
    [SSH_CERT]
ssh-ca inspect id-cert.pub
    SSH_CERT
ssh-ca revocation-list ca
    {file}
ssh-ca setup ca
    {accept_users present_host public_key_file refuse_hosts revocation_list trust_hosts}
keys rotate id --to new --no-hosts --yes
    {hosts new old retired}
keys rotations
    [{hosts new old retired}]
git status
    {address format key signs_commits}
git setup --ssh-key new
    {allowed_signer changes[{new old option}] saved}
git setup --ssh-key new --nix
    {text}
git setup --ssh-key new --save
    {allowed_signer changes[{new old option}] saved}
git test
    {text}
git setup --undo --save
    {allowed_signer changes[{new old option}] saved}
";

fn expand(fields: &str) -> String {
    PARTS
        .iter()
        .fold(fields.to_owned(), |fields, (name, part)| {
            fields.replace(name, part)
        })
}

/// Whether all dates are numbers, which every program can compare.
fn has_plain_dates(value: &Value) -> bool {
    const DATES: [&str; 5] = ["created", "starts", "expires", "time", "added"];
    match value {
        Value::Object(fields) => fields.iter().all(|(name, value)| {
            let is_date = value.is_null() || value.is_u64();
            has_plain_dates(value) && (is_date || !DATES.contains(&name.as_str()))
        }),
        Value::Array(list) => list.iter().all(has_plain_dates),
        _ => true,
    }
}

fn check(commands: &str) {
    let home = tempfile::tempdir().unwrap();
    let path = |name: &str| home.path().join(name);
    for folder in ["config", "rel"] {
        std::fs::create_dir(path(folder)).unwrap();
    }
    for (name, text) in [
        ("pw", "correct horse\n"),
        ("letter", "Dear Bob\n"),
        ("rel/app", "app\n"),
        (
            "config/gitconfig",
            "[user]\nname = Me\nemail = me@example.org\n",
        ),
    ] {
        std::fs::write(path(name), text).unwrap();
    }
    let run = |line: &str, json: bool| {
        let mut command = isolated(env!("CARGO_BIN_EXE_keymanager"), home.path());
        command.args(json.then_some("--json"));
        command.args(line.split(' ').map(|word| word.replace("Me_", "Me ")));
        command.output().unwrap()
    };
    let mut lines = commands.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some((line, file)) = line.split_once(" > ") {
            let output = run(line, false);
            assert!(output.status.success(), "{line}: {output:?}");
            std::fs::write(path(file), output.stdout).unwrap();
            continue;
        }
        let output = run(line, true);
        let expected = expand(lines.next().unwrap().trim());
        if output.stdout.is_empty() {
            assert_eq!(expected, "nothing", "{line}: {output:?}");
            assert!(output.status.success(), "{line}: {output:?}");
            continue;
        }
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["version"], 1);
        let data = &result["data"];
        assert!(has_plain_dates(data), "{line}: {data}");
        let expected = expected.replace("an empty list", "");
        assert_eq!(json_fields(data), expected, "{line}: {data}");
        assert!(data.is_object() || data.is_array(), "{line}: {data}");
    }
}

#[test]
fn fields_of_our_own_commands_stay() {
    check(WITHOUT_TOOLS);
}

#[test]
fn fields_of_trusted_certificates_stay() {
    check(TRUST);
}

#[test]
fn fields_of_commands_that_need_openssh_and_git_stay() {
    if have_tools(&["ssh", "ssh-keygen", "git"]) {
        check(WITH_OPENSSH);
    }
}
