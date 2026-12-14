use crate::Result;
use openssl::{
    ssl::{SslConnector, SslMethod, SslVerifyMode},
    stack::Stack,
    x509::{
        store::X509StoreBuilder,
        verify::{X509CheckFlags, X509VerifyParam},
        X509PurposeId, X509StoreContext, X509,
    },
};
use serde::Serialize;
use std::{
    fs::File,
    io::{self, Read},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    path::Path,
    time::Duration,
};

const LIMIT: u64 = 16 * 1024 * 1024;
const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

pub fn read(mut reader: impl Read) -> Result<Vec<X509>> {
    let mut data = Vec::new();
    reader.by_ref().take(LIMIT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > LIMIT {
        return Err("certificate input exceeds 16 MiB".into());
    }
    if data.first() == Some(&0x30) {
        let cert = X509::from_der(&data).map_err(|_| "invalid DER certificate")?;
        if cert.to_der()?.len() != data.len() {
            return Err("unexpected data after DER certificate".into());
        }
        return Ok(vec![cert]);
    }
    let mut rest = std::str::from_utf8(&data)
        .map_err(|_| "expected an X.509 certificate in PEM or DER format")?;
    let mut certs = Vec::new();
    while let Some((_, body)) = rest.split_once(BEGIN) {
        let (block, tail) = body.split_once(END).ok_or("missing END CERTIFICATE")?;
        if block.contains(BEGIN) {
            return Err("nested PEM certificates".into());
        }
        let pem = format!("{BEGIN}{block}{END}\n");
        certs.push(X509::from_pem(pem.as_bytes()).map_err(|_| "invalid PEM certificate")?);
        if certs.len() > 256 {
            return Err("more than 256 certificates in input".into());
        }
        rest = tail;
    }
    if certs.is_empty() {
        return Err("no X.509 certificates found (expected PEM or DER)".into());
    }
    Ok(certs)
}

pub fn file(path: &str) -> Result<Vec<X509>> {
    let f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    read(f).map_err(|e| format!("{path}: {e}").into())
}

// Require a port so a missing filename never becomes an implicit DNS lookup.
fn endpoint(s: &str) -> Option<(&str, u16)> {
    let (host, port) = s.rsplit_once(':')?;
    let port = port.parse::<u16>().ok().filter(|&p| p > 0)?;
    if let Some(ip) = host.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        ip.parse::<std::net::Ipv6Addr>().ok()?;
        return Some((ip, port));
    }
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
    {
        return None;
    }
    Some((host, port))
}

pub fn load(source: &str) -> Result<(Vec<X509>, Option<String>)> {
    if source == "-" {
        return Ok((read(io::stdin().lock())?, None));
    }
    if let Some((host, port)) = endpoint(source) {
        // Windows may report an invalid filename for host:port.
        if !Path::new(source).exists() {
            return Ok((remote(host, port)?, Some(host.into())));
        }
    }
    Ok((file(source)?, None))
}

fn remote(host: &str, port: u16) -> Result<Vec<X509>> {
    let timeout = Duration::from_secs(8);
    let mut last = None;
    let tcp = (host, port)
        .to_socket_addrs()?
        .take(8)
        .find_map(|addr| {
            TcpStream::connect_timeout(&addr, timeout)
                .map_err(|e| last = Some(e))
                .ok()
        })
        .ok_or_else(|| {
            last.map(|e| e.to_string())
                .unwrap_or("no address found".into())
        })?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    // Capture even an expired chain. Send no application data. verify() performs
    // the independent server-purpose and hostname checks against local roots.
    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    builder.set_verify(SslVerifyMode::NONE);
    let stream = builder
        .build()
        .connect(host, tcp)
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    let chain = stream
        .ssl()
        .peer_cert_chain()
        .ok_or("peer supplied no certificates")?;
    if chain.is_empty() {
        return Err("empty TLS certificate chain".into());
    }
    Ok(chain.iter().map(|cert| cert.to_owned()).collect())
}

#[derive(Serialize)]
pub struct Trust {
    pub verified: bool,
    pub reason: String,
    pub roots: String,
    pub hostname: Option<String>,
    pub path: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn verify(certs: &[X509], ca: Option<&str>, host: Option<String>) -> Result<Trust> {
    let mut store = X509StoreBuilder::new()?;
    let mut warnings = Vec::new();
    let roots = if let Some(path) = ca {
        for root in file(path)? {
            store.add_cert(root)?;
        }
        format!("CA file {path}")
    } else {
        let native = rustls_native_certs::load_native_certs();
        let mut skipped = native.errors.len();
        let mut added = 0;
        for der in native.certs {
            if X509::from_der(&der)
                .and_then(|root| store.add_cert(root))
                .is_ok()
            {
                added += 1;
            } else {
                skipped += 1;
            }
        }
        if added == 0 {
            warnings.push("no local trust roots loaded".into());
        }
        if skipped > 0 {
            warnings.push(format!("{skipped} trust store loading error(s)"));
        }
        "system roots".into()
    };
    if let Some(name) = host.as_deref() {
        let mut param = X509VerifyParam::new()?;
        param.set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
        if let Ok(ip) = name.parse::<IpAddr>() {
            param.set_ip(ip)?;
        } else {
            param.set_host(name)?;
        }
        store.set_param(&param)?;
        store.set_purpose(X509PurposeId::SSL_SERVER)?;
    }
    let mut intermediates = Stack::new()?;
    for cert in &certs[1..] {
        intermediates.push(cert.clone())?;
    }
    let mut ctx = X509StoreContext::new()?;
    let trust = ctx.init(&store.build(), &certs[0], &intermediates, |context| {
        let verified = context.verify_cert()?;
        let reason = if verified {
            "verified".to_owned()
        } else {
            format!(
                "{} (depth {})",
                context.error().error_string(),
                context.error_depth()
            )
        };
        let path = context
            .chain()
            .into_iter()
            .flat_map(|chain| chain.iter().rev())
            .map(|cert| crate::model::label(cert.subject_name()))
            .collect();
        Ok(Trust {
            verified,
            reason,
            roots,
            hostname: host,
            path,
            warnings,
        })
    })?;
    Ok(trust)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_requires_explicit_port() {
        for local in [
            "example.com",
            "missing.crt",
            "C:\\certs\\host.crt",
            "./foo:443",
            "foo:0",
            "host:65536",
        ] {
            assert_eq!(endpoint(local), None);
        }
        assert_eq!(endpoint("[::1]:443"), Some(("::1", 443)));
        assert_eq!(endpoint("example.com:443"), Some(("example.com", 443)));
    }
}
