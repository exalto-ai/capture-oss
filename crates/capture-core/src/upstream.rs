//! Notary-owned upstream resolution. Public-only sessions pin a checked address
//! so DNS cannot change between validation and the actual connection.
use anyhow::{Result, bail, ensure};
use std::net::{IpAddr, SocketAddr};
use tokio::net::TcpStream;

fn public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            ip.octets() != [168, 63, 129, 16]
                && !matches!(a, 0 | 10 | 127 | 224..=255)
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 169 && b == 254)
                && !(a == 172 && (16..=31).contains(&b))
                && !(a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2))))
                && !(a == 192 && b == 88 && c == 99)
                && !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                && !(a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => {
            // Permit global unicast only; exclude IETF special assignments,
            // documentation, 6to4 and translation/tunnelling address spaces.
            let s = ip.segments();
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x0200)
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && s[0] != 0x2002
                && s[0] != 0x3ffe
                && !(s[0] == 0x3fff && (s[1] & 0xf000) == 0)
        }
    }
}

fn validate_public_addresses(addresses: &[SocketAddr]) -> Result<()> {
    ensure!(!addresses.is_empty(), "provider hostname has no addresses");
    ensure!(
        addresses.iter().all(|address| public_address(address.ip())),
        "provider hostname must resolve only to public addresses"
    );
    Ok(())
}

pub(crate) async fn connect(host: &str, public_only: bool) -> Result<TcpStream> {
    if !public_only {
        return Ok(TcpStream::connect((host, 443)).await?);
    }
    ensure!(
        super::providers::valid_provider_hostname(host),
        "invalid provider hostname"
    );
    let addresses = tokio::net::lookup_host((host, 443))
        .await?
        .collect::<Vec<_>>();
    validate_public_addresses(&addresses)?;
    // Connect to the already checked socket addresses, never resolve again.
    for address in addresses {
        if let Ok(stream) = TcpStream::connect(address).await {
            return Ok(stream);
        }
    }
    bail!("could not connect to provider")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_dns_answer_must_be_public_and_empty_or_mixed_answers_fail_closed() {
        let public = "1.1.1.1:443".parse().unwrap();
        let private = "127.0.0.1:443".parse().unwrap();
        assert!(validate_public_addresses(&[]).is_err());
        assert!(validate_public_addresses(&[public, private]).is_err());
        assert!(validate_public_addresses(&[private, public]).is_err());
        assert!(validate_public_addresses(&[public]).is_ok());
    }

    #[test]
    fn private_special_and_tunnel_addresses_are_denied() {
        for address in [
            "0.0.0.0",
            "10.1.2.3",
            "127.0.0.1",
            "100.100.100.200",
            "169.254.169.254",
            "168.63.129.16",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.0.9",
            "198.18.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001::1",
            "2001:db8::1",
            "2002:a00:1::",
            "3fff::1",
        ] {
            assert!(!public_address(address.parse().unwrap()), "{address}");
        }
        for address in [
            "192.0.8.1",
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(public_address(address.parse().unwrap()), "{address}");
        }
    }
}
