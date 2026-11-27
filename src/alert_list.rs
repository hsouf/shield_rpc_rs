//! Loading the scam alert list.
//!
//! The default source is the manually curated list maintained in Forta's scam-detector kit
//! (contributions from CertiK, AegisWeb3, PeckShield, BlockSec and others): a TSV file
//! whose `Entity` column holds the flagged addresses.

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use alloy_primitives::Address;
use url::Url;

pub const DEFAULT_ALERT_LIST: &str = "https://raw.githubusercontent.com/forta-network/starter-kits/1131fb4a3221c611d931c7b212fb6a4077934d6b/scam-detector-py/manual_alert_list.tsv";

const ADDRESS_COLUMN: &str = "Entity";

/// Where to load the alert list from: an `http(s)://` URL or a local file path.
#[derive(Debug, Clone)]
pub enum Source {
    Url(Url),
    File(PathBuf),
}

impl FromStr for Source {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match Url::parse(s) {
            Ok(url) if matches!(url.scheme(), "http" | "https") => Self::Url(url),
            _ => Self::File(PathBuf::from(s)),
        })
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url(url) => url.fmt(f),
            Self::File(path) => path.display().fmt(f),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AlertListError {
    #[error("failed to download alert list")]
    Http(#[from] reqwest::Error),
    #[error("failed to read alert list file")]
    Io(#[from] std::io::Error),
    #[error("malformed alert list")]
    Csv(#[from] csv::Error),
    #[error("alert list has no `{ADDRESS_COLUMN}` column")]
    MissingColumn,
}

/// Fetches and parses the alert list.
pub async fn load(
    source: &Source,
    http: &reqwest::Client,
) -> Result<HashSet<Address>, AlertListError> {
    let text = match source {
        Source::Url(url) => {
            http.get(url.clone())
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?
        }
        Source::File(path) => tokio::fs::read_to_string(path).await?,
    };
    parse_tsv(&text)
}

/// Parses the TSV, skipping rows whose entity isn't an address (the list also contains
/// URLs and other entity kinds).
pub fn parse_tsv(text: &str) -> Result<HashSet<Address>, AlertListError> {
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(b'\t')
        .flexible(true)
        .from_reader(text.as_bytes());

    let column = reader
        .headers()?
        .iter()
        .position(|h| h.trim() == ADDRESS_COLUMN)
        .ok_or(AlertListError::MissingColumn)?;

    let mut addresses = HashSet::new();
    let mut skipped = 0usize;
    for record in reader.records() {
        let record = record?;
        let entity = record.get(column).map_or("", str::trim);
        match parse_address(entity) {
            Some(address) => {
                addresses.insert(address);
            }
            None if entity.is_empty() => {}
            None => {
                skipped += 1;
                tracing::trace!(%entity, "skipping non-address alert list entry");
            }
        }
    }
    if skipped > 0 {
        tracing::debug!(skipped, "skipped non-address alert list entries");
    }
    Ok(addresses)
}

/// Strict parse: requires the `0x` prefix and exactly 40 hex characters, any case.
fn parse_address(s: &str) -> Option<Address> {
    let hex = s.strip_prefix("0x")?;
    (hex.len() == 40).then(|| hex.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    #[test]
    fn parses_addresses_and_skips_everything_else() {
        let tsv = "Comment\tEntity\tType\n\
                   phishing\t0x58ACD5E031DB6AEDFCBFE68F08B551C742F3BD3D\taddress\n\
                   drainer\t 0x1111111111111111111111111111111111111111 \taddress\n\
                   site\thttps://evil.example\turl\n\
                   short\t0x1234\taddress\n\
                   ragged row\n\
                   empty\t\taddress\n";
        let list = parse_tsv(tsv).unwrap();
        assert_eq!(
            list,
            HashSet::from([
                address!("0x58acd5e031db6aedfcbfe68f08b551c742f3bd3d"),
                address!("0x1111111111111111111111111111111111111111"),
            ])
        );
    }

    #[test]
    fn missing_column_is_an_error() {
        assert!(matches!(
            parse_tsv("a\tb\n1\t2\n"),
            Err(AlertListError::MissingColumn)
        ));
    }

    #[test]
    fn source_parsing() {
        assert!(matches!(DEFAULT_ALERT_LIST.parse(), Ok(Source::Url(_))));
        assert!(matches!("./list.tsv".parse(), Ok(Source::File(_))));
        assert!(matches!("C:\\list.tsv".parse(), Ok(Source::File(_))));
    }
}
