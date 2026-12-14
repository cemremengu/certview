use crate::{Result, input::Trust};
use openssl::{
    hash::MessageDigest,
    nid::Nid,
    pkey::Id,
    x509::{X509, X509NameRef},
};
use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr};
use x509_parser::prelude::*;

#[derive(Serialize)]
pub struct Report {
    pub source: String,
    pub certificates: Vec<Certificate>,
    pub trust: Trust,
}

#[derive(Serialize)]
pub struct Certificate {
    pub issued_to: String,
    pub issued_by: String,
    pub subject: Vec<Field>,
    pub issuer: Vec<Field>,
    pub not_before: String,
    pub not_after: String,
    pub seconds_until_expiry: i64,
    pub validity: &'static str,
    pub alternative_names: Vec<Field>,
    pub version: i32,
    pub serial_number: String,
    pub signature_algorithm: String,
    pub public_key: String,
    pub ca: Option<bool>,
    pub path_length: Option<u32>,
    pub key_usage: Option<String>,
    pub extended_key_usage: Vec<String>,
    pub sha1: String,
    pub sha256: String,
    pub extensions: Vec<Extension>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
}
#[derive(Serialize)]
pub struct Extension {
    pub oid: String,
    pub critical: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_hex: Option<String>,
}
#[derive(Serialize)]
pub struct Field {
    pub name: String,
    pub value: String,
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (i, x) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        write!(out, "{x:02X}").unwrap();
    }
    out
}
pub fn label(n: &X509NameRef) -> String {
    n.entries_by_nid(Nid::COMMONNAME)
        .chain(n.entries_by_nid(Nid::ORGANIZATIONNAME))
        .chain(n.entries())
        .find_map(|entry| entry.data().to_string().ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "(empty name)".into())
}
fn fields(n: &X509NameRef) -> Vec<Field> {
    n.entries()
        .map(|entry| {
            let obj = entry.object();
            let name = match obj.nid() {
                Nid::COMMONNAME => "Common Name".into(),
                Nid::ORGANIZATIONNAME => "Organization".into(),
                Nid::ORGANIZATIONALUNITNAME => "Unit".into(),
                Nid::COUNTRYNAME => "Country".into(),
                Nid::LOCALITYNAME => "Locality".into(),
                Nid::STATEORPROVINCENAME => "State / Province".into(),
                _ => obj.to_string(),
            };
            Field {
                name,
                value: entry
                    .data()
                    .to_string()
                    .unwrap_or_else(|_| hex(entry.data().as_slice())),
            }
        })
        .collect()
}

fn iso(t: ASN1Time) -> String {
    let d = t.to_datetime();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        d.year(),
        d.month() as u8,
        d.day(),
        d.hour(),
        d.minute(),
        d.second()
    )
}
fn validity(start: i64, end: i64, now: i64) -> &'static str {
    if start > end {
        "invalid_interval"
    } else if now < start {
        "not_yet_valid"
    } else if now > end {
        "expired"
    } else {
        "valid"
    }
}
impl Certificate {
    pub fn parse(x: &X509, now: i64, details: bool, verbose: bool) -> Result<Self> {
        let der = x.to_der()?;
        let (_, cert) =
            parse_x509_certificate(&der).map_err(|e| format!("cannot decode X.509 fields: {e}"))?;
        let dates = cert.validity();
        let mut alternative_names = Vec::new();
        let mut ca = None;
        let mut path_length = None;
        let mut key_usage = None;
        let mut extended_key_usage = Vec::new();
        let mut extensions = Vec::new();
        for ext in cert.extensions() {
            extensions.push(Extension {
                oid: ext.oid.to_id_string(),
                critical: ext.critical,
                value_hex: verbose.then(|| hex(ext.value)),
            });
            match ext.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(san) => {
                    for n in &san.general_names {
                        let (kind, value) = match n {
                            GeneralName::DNSName(s) => ("DNS", s.to_string()),
                            GeneralName::RFC822Name(s) => ("Email", s.to_string()),
                            GeneralName::URI(s) => ("URI", s.to_string()),
                            GeneralName::IPAddress(b) if b.len() == 4 => {
                                ("IP", Ipv4Addr::from(<[u8; 4]>::try_from(*b)?).to_string())
                            }
                            GeneralName::IPAddress(b) if b.len() == 16 => {
                                ("IP", Ipv6Addr::from(<[u8; 16]>::try_from(*b)?).to_string())
                            }
                            _ => ("Other", n.to_string()),
                        };
                        alternative_names.push(Field {
                            name: kind.into(),
                            value,
                        });
                    }
                }
                ParsedExtension::BasicConstraints(b) => {
                    ca = Some(b.ca);
                    path_length = b.path_len_constraint;
                }
                ParsedExtension::KeyUsage(k) => key_usage = Some(k.to_string()),
                ParsedExtension::ExtendedKeyUsage(e) => {
                    for (enabled, title) in [
                        (e.any, "Any"),
                        (e.server_auth, "TLS server"),
                        (e.client_auth, "TLS client"),
                        (e.code_signing, "Code signing"),
                        (e.email_protection, "Email protection"),
                        (e.time_stamping, "Time stamping"),
                        (e.ocsp_signing, "OCSP signing"),
                    ] {
                        if enabled {
                            extended_key_usage.push(title.into());
                        }
                    }
                    extended_key_usage.extend(e.other.iter().map(|oid| oid.to_id_string()));
                }
                _ => {}
            }
        }
        let public_key = match x.public_key() {
            Ok(key) => {
                let algorithm = match key.id() {
                    Id::RSA => "RSA".to_owned(),
                    Id::RSA_PSS => "RSA-PSS".into(),
                    Id::EC => "EC".into(),
                    Id::DSA => "DSA".into(),
                    Id::ED25519 => "Ed25519".into(),
                    Id::ED448 => "Ed448".into(),
                    _ => cert.public_key().algorithm.algorithm.to_id_string(),
                };
                format!("{} ({} bits)", algorithm, key.bits())
            }
            Err(_) => cert.public_key().algorithm.algorithm.to_id_string(),
        };
        let issued_to = if x.subject_name().entries().next().is_none() {
            alternative_names
                .first()
                .map(|n| n.value.clone())
                .unwrap_or_else(|| label(x.subject_name()))
        } else {
            label(x.subject_name())
        };
        Ok(Self {
            issued_to,
            issued_by: label(x.issuer_name()),
            subject: fields(x.subject_name()),
            issuer: fields(x.issuer_name()),
            not_before: iso(dates.not_before),
            not_after: iso(dates.not_after),
            seconds_until_expiry: dates.not_after.timestamp() - now,
            validity: validity(
                dates.not_before.timestamp(),
                dates.not_after.timestamp(),
                now,
            ),
            alternative_names,
            version: x.version() + 1,
            serial_number: hex(cert.raw_serial()),
            signature_algorithm: x.signature_algorithm().object().to_string(),
            public_key,
            ca,
            path_length,
            key_usage,
            extended_key_usage,
            extensions,
            sha1: hex(&x.digest(MessageDigest::sha1())?),
            sha256: hex(&x.digest(MessageDigest::sha256())?),
            details: if details || verbose {
                Some(String::from_utf8_lossy(&x.to_text()?).into_owned())
            } else {
                None
            },
            pem: if verbose {
                Some(String::from_utf8(x.to_pem()?)?)
            } else {
                None
            },
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validity_boundaries() {
        assert_eq!(validity(2, 5, 1), "not_yet_valid");
        assert_eq!(validity(2, 5, 2), "valid");
        assert_eq!(validity(2, 5, 5), "valid");
        assert_eq!(validity(2, 5, 6), "expired");
        assert_eq!(validity(5, 2, 3), "invalid_interval");
    }
}
