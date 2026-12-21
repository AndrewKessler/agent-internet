use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpStream, lookup_host},
    time::timeout,
};
use tokio_rustls::TlsConnector;
use url::Url;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STATUS_LINE_BYTES: usize = 1024;

/// Probe a signed route endpoint using only an operator-configured exact-host
/// allowlist. Returns Some(latency_ms) for an HTTP 2xx response, None for a
/// network/TLS/HTTP failure, and Err for a policy rejection.
pub async fn probe_endpoint(
    endpoint: &str,
    allowed_hosts: &HashSet<String>,
) -> Result<Option<u32>, String> {
    let url = Url::parse(endpoint).map_err(|_| "route endpoint is not a valid URL".to_string())?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port_or_known_default() != Some(443)
    {
        return Err(
            "endpoint probes require HTTPS on port 443 without embedded credentials".into(),
        );
    }
    let host = url
        .host_str()
        .ok_or_else(|| "endpoint URL has no hostname".to_string())?;
    if host.parse::<IpAddr>().is_ok() {
        return Err("IP-literal endpoints are not eligible for probing".into());
    }
    let normalized_host = normalize_host(host);
    if !allowed_hosts.contains(&normalized_host) {
        return Err("endpoint hostname is not in ENDPOINT_PROBE_ALLOWED_HOSTS".into());
    }

    let addresses: Vec<SocketAddr> = match timeout(PROBE_TIMEOUT, lookup_host((host, 443))).await {
        Ok(Ok(addresses)) => addresses.collect(),
        _ => return Ok(None),
    };
    if addresses.is_empty() {
        return Ok(None);
    }
    // Reject the entire DNS answer if any result is non-public. Connect to the
    // selected resolved socket directly, rather than resolving again at connect.
    if addresses
        .iter()
        .any(|address| !is_public_unicast(address.ip()))
    {
        return Err("DNS for the allowed hostname resolved to a non-public address".into());
    }

    let address = addresses[0];
    let started = Instant::now();
    let request = async {
        let stream = TcpStream::connect(address).await.map_err(|_| ())?;
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(std::sync::Arc::new(config));
        let server_name =
            rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| ())?;
        let mut tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|_| ())?;

        let mut path = url.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nUser-Agent: AgentInternet-HealthProbe/0.1\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(request.as_bytes()).await.map_err(|_| ())?;
        let mut reader = BufReader::new(tls);
        let mut status_line = Vec::new();
        let bytes = reader
            .read_until(b'\n', &mut status_line)
            .await
            .map_err(|_| ())?;
        if bytes == 0 || bytes > MAX_STATUS_LINE_BYTES {
            return Err(());
        }
        let status_line = std::str::from_utf8(&status_line).map_err(|_| ())?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or(())?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(())
        }
    };

    match timeout(PROBE_TIMEOUT, request).await {
        Ok(Ok(())) => Ok(Some(
            started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32,
        )),
        _ => Ok(None),
    }
}

fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn is_public_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segments = ip.segments();
    // Conservatively allow global-unicast 2000::/3 only. Exclude documentation.
    (segments[0] & 0xe000) == 0x2000
        && !(segments[0] == 0x2001 && (segments[1] <= 0x01ff || segments[1] == 0x0db8))
        && segments[0] != 0x2002
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_and_special_ipv4_ranges() {
        for address in [
            "0.0.0.1",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "192.0.2.1",
            "203.0.113.1",
            "224.0.0.1",
        ] {
            assert!(!is_public_unicast(address.parse().unwrap()), "{address}");
        }
        assert!(is_public_unicast("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn rejects_non_global_ipv6_ranges() {
        for address in ["::1", "::", "fc00::1", "fe80::1", "ff02::1", "2001:db8::1"] {
            assert!(!is_public_unicast(address.parse().unwrap()), "{address}");
        }
        assert!(is_public_unicast("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn normalizes_allowlist_hostnames() {
        assert_eq!(
            normalize_host("Service.Example.COM."),
            "service.example.com"
        );
    }

    #[tokio::test]
    async fn rejects_http_and_unlisted_hosts_before_network_access() {
        let allowlist = HashSet::from(["service.example.com".to_string()]);
        assert!(
            probe_endpoint("http://service.example.com/mcp", &allowlist)
                .await
                .is_err()
        );
        assert!(
            probe_endpoint("https://other.example.com/mcp", &allowlist)
                .await
                .is_err()
        );
        assert!(
            probe_endpoint("https://127.0.0.1/mcp", &allowlist)
                .await
                .is_err()
        );
    }
}
