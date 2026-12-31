//! Certificates of every kind, also wrong ones.

use km_testkit::Sandbox;
use km_x509::chain::{self, Certificate, Judgement, Purpose, Trust};
use km_x509::issue::{Usage, now};
use km_x509::trust::Trusted;
use km_x509::verify::{Check, Outcome, Report};
use km_x509::weak::Weak;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CustomExtension,
    DistinguishedName, DnType, DnValue, GeneralSubtree, IsCa, Issuer, KeyIdMethod, KeyPair,
    KeyUsagePurpose, NameConstraints, RevokedCertParams, SanType, SerialNumber, SigningKey,
    date_time_ymd,
};
use rsa::PrivateKey;
use rsa::pkcs1::EncodeRsaPublicKey;
use rustls::pki_types::{CertificateDer, UnixTime};
use sha1::Sha1;
use sha2::Sha256;
use std::time::Duration;

pub type Der = Vec<u8>;

/// Somebody with a name and a key.
pub struct Party {
    pub name: DistinguishedName,
    pub key: KeyPair,
    /// Replaces the key, for signatures that the usual library does not make.
    old: Option<OldKey>,
}

/// An RSA key of any length, which can also sign with SHA-1.
struct OldKey {
    key: PrivateKey,
    /// The public key as certificates have it.
    public: Der,
}

impl OldKey {
    fn new(bits: usize) -> Self {
        let key = PrivateKey::new(&mut rand::rng(), bits).unwrap();
        let public = key.to_public_key().to_pkcs1_der().unwrap();
        let public = [&[0], public.as_bytes()].concat();
        Self {
            key,
            public: tlv(0x30, &[RSA.to_vec(), tlv(3, &public)].concat()),
        }
    }

    fn sign(&self, data: &[u8], has_sha1: bool) -> Der {
        if has_sha1 {
            self.key.pkcs1v15_sign::<Sha1>(data).unwrap()
        } else {
            self.key.pkcs1v15_sign::<Sha256>(data).unwrap()
        }
    }
}

const RSA: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
const RSA_SHA1: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05\x05\x00";
const RSA_SHA256: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";

pub fn named(name: &str) -> DistinguishedName {
    let mut all = DistinguishedName::new();
    all.push(DnType::CommonName, name);
    all
}

/// A name with a mail address in it.
pub fn named_with_mail(name: &str, mail: &str) -> DistinguishedName {
    let mut all = named(name);
    let kind = DnType::CustomDnType(vec![1, 2, 840, 113_549, 1, 9, 1]);
    all.push(kind, DnValue::Ia5String(mail.try_into().unwrap()));
    all
}

/// An ordinary certificate that is valid from 2020 to 2040.
pub fn person(params: &mut CertificateParams) {
    params.not_before = date_time_ymd(2020, 1, 1);
    params.not_after = date_time_ymd(2040, 1, 1);
}

/// The certificate of an authority.
pub fn ca(params: &mut CertificateParams) {
    person(params);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
}

pub fn permit(params: &mut CertificateParams, rule: GeneralSubtree) {
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![rule],
        excluded_subtrees: Vec::new(),
    });
}

pub fn extension(oid: &[u64], content: &[u8], critical: bool) -> CustomExtension {
    let mut extension = CustomExtension::from_oid_content(oid, content.to_vec());
    extension.set_criticality(critical);
    extension
}

pub fn dns(name: &str) -> SanType {
    SanType::DnsName(name.try_into().unwrap())
}

pub fn mail(name: &str) -> SanType {
    SanType::Rfc822Name(name.try_into().unwrap())
}

impl Party {
    pub fn new(name: &str) -> Self {
        Self::with(named(name), KeyPair::generate().unwrap())
    }

    pub const fn with(name: DistinguishedName, key: KeyPair) -> Self {
        Self {
            name,
            key,
            old: None,
        }
    }

    /// Somebody with an RSA key of this length.
    pub fn old(name: &str, bits: usize) -> Self {
        Self {
            old: Some(OldKey::new(bits)),
            ..Self::new(name)
        }
    }

    /// Whether this one can sign with SHA-1.
    pub const fn is_old(&self) -> bool {
        self.old.is_some()
    }

    /// Certifies the key of somebody.
    pub fn issue(&self, to: &Self, change: impl FnOnce(&mut CertificateParams)) -> Der {
        self.issue_with(false, to, change)
    }

    /// The same with SHA-1, if this is an old key.
    pub fn issue_with(
        &self,
        has_sha1: bool,
        to: &Self,
        change: impl FnOnce(&mut CertificateParams),
    ) -> Der {
        let mut params = CertificateParams::default();
        person(&mut params);
        params.distinguished_name = to.name.clone();
        change(&mut params);
        let mut own = CertificateParams::default();
        own.distinguished_name = self.name.clone();
        let issuer = Issuer::from_params(&own, &self.key);
        let der = params.signed_by(&to.key, &issuer).unwrap().der().to_vec();
        if self.old.is_none() && to.old.is_none() {
            return der;
        }
        self.seal(&der, 2, has_sha1, |fields| {
            if let Some(old) = &to.old {
                fields[6].clone_from(&old.public);
            }
        })
    }

    pub fn root(&self) -> Der {
        self.issue(self, ca)
    }

    /// A current list that withdraws these certificates.
    pub fn revoke(&self, certificates: &[&Der]) -> Der {
        self.list(certificates, 2040)
    }

    /// A list of what was revoked, which is good until the start of a year.
    pub fn list(&self, certificates: &[&Der], end: i32) -> Der {
        let mut own = CertificateParams::default();
        ca(&mut own);
        own.distinguished_name = self.name.clone();
        let revoked = certificates.iter().map(|der| RevokedCertParams {
            serial_number: SerialNumber::from_slice(serial(der)),
            revocation_time: date_time_ymd(2021, 1, 1),
            reason_code: None,
            invalidity_date: None,
        });
        let list = CertificateRevocationListParams {
            this_update: date_time_ymd(2021, 1, 1),
            next_update: date_time_ymd(end, 1, 1),
            crl_number: SerialNumber::from(1),
            issuing_distribution_point: None,
            revoked_certs: revoked.collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        };
        let issuer = Issuer::from_params(&own, &self.key);
        let der = list.signed_by(&issuer).unwrap().der().to_vec();
        if self.old.is_none() {
            return der;
        }
        self.seal(&der, 1, false, |_| {})
    }

    /// Changes signed fields and signs them again. The number of the algorithm is in
    /// this field, too.
    fn seal(
        &self,
        der: &[u8],
        place: usize,
        has_sha1: bool,
        change: impl FnOnce(&mut Vec<Der>),
    ) -> Der {
        let (contents, _) = split(der);
        let mut signed = fields(split(contents).0);
        change(&mut signed);
        if self.old.is_some() {
            signed[place] = if has_sha1 { RSA_SHA1 } else { RSA_SHA256 }.to_vec();
        }
        let algorithm = signed[place].clone();
        let body = tlv(0x30, &signed.concat());
        let signature = self.old.as_ref().map_or_else(
            || self.key.sign(&body).unwrap(),
            |old| old.sign(&body, has_sha1),
        );
        let signature = tlv(3, &[&[0], &signature[..]].concat());
        tlv(0x30, &[body, algorithm, signature].concat())
    }
}

fn tlv(tag: u8, content: &[u8]) -> Der {
    let length = u16::try_from(content.len()).unwrap().to_be_bytes();
    let mut der = match length {
        [0, short @ 0..=127] => vec![tag, short],
        [0, long] => vec![tag, 0x81, long],
        [high, low] => vec![tag, 0x82, high, low],
    };
    der.extend(content);
    der
}

/// Splits a value into its content and what follows it.
fn split(der: &[u8]) -> (&[u8], &[u8]) {
    let (start, length) = match der[1] {
        0x81 => (3, usize::from(der[2])),
        0x82 => (4, usize::from(der[2]) * 256 + usize::from(der[3])),
        short => (2, usize::from(short)),
    };
    (&der[start..start + length], &der[start + length..])
}

fn fields(mut content: &[u8]) -> Vec<Der> {
    let mut all = Vec::new();
    while !content.is_empty() {
        let (_, rest) = split(content);
        all.push(content[..content.len() - rest.len()].to_vec());
        content = rest;
    }
    all
}

fn serial(der: &[u8]) -> &[u8] {
    let (tbs, _) = split(split(der).0);
    split(split(tbs).1).0
}

/// Changes the signed fields of a certificate or a list, and signs it again.
pub fn forge(der: &[u8], signer: &KeyPair, change: impl FnOnce(&mut Vec<Der>)) -> Der {
    let (certificate, _) = split(der);
    let mut contents = fields(split(certificate).0);
    change(&mut contents);
    let body = tlv(0x30, &contents.concat());
    let algorithm = &fields(certificate)[1];
    let signature = [vec![0], signer.sign(&body).unwrap()].concat();
    tlv(
        0x30,
        &[body, algorithm.clone(), tlv(3, &signature)].concat(),
    )
}

/// Makes a certificate of version 1, which has no extensions.
pub fn version_1(der: &[u8], signer: &KeyPair) -> Der {
    forge(der, signer, |fields| {
        fields.retain(|field| !matches!(field[0], 0xa0 | 0xa3));
    })
}

/// Limits a revocation list with the fields of an issuing distribution point, and
/// signs it again.
pub fn scoped(list: &[u8], signer: &KeyPair, limits: &[u8]) -> Der {
    let point = tlv(4, &tlv(0x30, limits));
    let point = tlv(
        0x30,
        &[b"\x06\x03\x55\x1d\x1c\x01\x01\xff", &point[..]].concat(),
    );
    forge(list, signer, |fields| {
        fields.retain(|field| field[0] != 0xa0);
        fields.push(tlv(0xa0, &tlv(0x30, &point)));
    })
}

/// A question about a certificate.
#[derive(Clone)]
pub struct Question {
    /// The certificate, followed by those that came with it.
    pub chain: Vec<Der>,
    pub own: Vec<Der>,
    pub system: Vec<Der>,
    pub distrusted: Vec<Der>,
    pub lists: Vec<Der>,
    pub purpose: Purpose,
    pub time: u64,
}

fn read(list: &[Der]) -> Vec<Certificate> {
    let read = list.iter().map(|der| Certificate::from_der(der).unwrap());
    read.collect()
}

impl Question {
    pub fn new(chain: &[&Der], own: &[&Der]) -> Self {
        let copy = |list: &[&Der]| list.iter().copied().cloned().collect();
        Self {
            chain: copy(chain),
            own: copy(own),
            system: Vec::new(),
            distrusted: Vec::new(),
            lists: Vec::new(),
            purpose: Purpose::Message,
            time: now(),
        }
    }

    pub fn server(self) -> Self {
        Self {
            purpose: Purpose::Server,
            ..self
        }
    }

    pub fn judge(&self, accepted: Weak) -> Judgement {
        let trusted = Trusted {
            authorities: read(&self.own),
            system: read(&self.system),
            distrusted: read(&self.distrusted),
            lists: self.lists.clone(),
            ..Trusted::default()
        };
        let chain = read(&self.chain);
        let (first, others) = chain.split_first().unwrap();
        chain::check(first, others, &trusted, self.purpose, self.time, accepted)
    }

    pub fn report(&self, accepted: Weak) -> Report {
        let check = Check {
            chain: self.chain.clone(),
            trusted: self.own.clone(),
            system: self.system.clone(),
            distrusted: read(&self.distrusted),
            lists: self.lists.clone(),
            time: self.time,
            usage: Some(if self.purpose == Purpose::Server {
                Usage::Server
            } else {
                Usage::Email
            }),
            accepted,
            ..Check::default()
        };
        check.run().unwrap()
    }

    /// What `webpki` says if it searches alone. It takes anyone who is trusted
    /// for an authority.
    pub fn webpki(&self) -> bool {
        let chain: Vec<_> = self.chain.iter().map(|der| der.clone().into()).collect();
        let roots = self.own.iter().chain(&self.system);
        let roots: Vec<CertificateDer<'_>> = roots.map(|der| der.clone().into()).collect();
        let anchors = roots.iter().map(webpki::anchor_from_trusted_cert);
        let anchors: Vec<_> = anchors.filter_map(Result::ok).collect();
        let purpose: &'static [u8] = if self.purpose == Purpose::Server {
            &[43, 6, 1, 5, 5, 7, 3, 1]
        } else {
            &[43, 6, 1, 5, 5, 7, 3, 4]
        };
        webpki::EndEntityCert::try_from(&chain[0]).is_ok_and(|end| {
            end.verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &anchors,
                &chain[1..],
                UnixTime::since_unix_epoch(Duration::from_secs(self.time)),
                webpki::KeyUsage::required_if_present(purpose),
                None,
                None,
            )
            .is_ok()
        })
    }

    /// What OpenSSL says, which gets no revocation lists.
    pub fn openssl(&self, sandbox: &Sandbox) -> bool {
        let pem = |list: &[Der]| -> String { read(list).iter().map(Certificate::to_pem).collect() };
        sandbox.write("first.pem", pem(&self.chain[..1]));
        sandbox.write("others.pem", pem(&self.chain[1..]));
        sandbox.write("roots.pem", pem(&[&self.own[..], &self.system].concat()));
        let purpose = if self.purpose == Purpose::Server {
            "sslserver"
        } else {
            "smimesign"
        };
        let mut arguments = format!(
            "verify -partial_chain -attime {} -purpose {purpose} -CAfile roots.pem",
            self.time
        );
        if self.chain.len() > 1 {
            arguments += " -untrusted others.pem";
        }
        arguments += " first.pem";
        let arguments: Vec<_> = arguments.split_whitespace().collect();
        sandbox.run("openssl", &arguments, b"").status.success()
    }
}

/// One word for the answer about a signature or a server. A question for the user
/// about something weak ends with a question mark.
pub fn word(judgement: &Judgement) -> &'static str {
    match (&judgement.trust, judgement.needs.is_none()) {
        (Trust::Trusted, _) => "trusted",
        (Trust::Unknown, _) => "unknown",
        (Trust::Expired, _) => "expired",
        (Trust::Revoked(_), _) => "revoked",
        (Trust::Refused(_), true) => "refused",
        (Trust::Refused(_), false) => "refused?",
    }
}

/// The same for `cert verify`.
pub fn outcome(report: &Report) -> &'static str {
    match (report.outcome(), report.needs.is_none()) {
        (Outcome::Trusted, _) => "trusted",
        (Outcome::UnknownAuthority, _) => "unknown",
        (Outcome::Invalid, true) => "invalid",
        (Outcome::Invalid, false) => "invalid?",
    }
}
