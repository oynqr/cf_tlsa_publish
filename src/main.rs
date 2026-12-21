// Copyright (C) 2026  Philipp David

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.

// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use log::{info, warn};
use serde::{Deserialize, Serialize};
use ureq::Agent;

/// Synchronise DANE TLSA 3 1 1 records for names in one zone on Cloudflare DNS.
///
/// Publishes the current and next SPKI hashes as TLSA records and removes
/// any stale 3 1 1 records for the same owner name.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// JSON file with the TLSA records ("-" for standard input)
    #[arg(long, conflicts_with_all = ["tlsa_name", "ttl", "current_hash", "next_hash"])]
    json: Option<PathBuf>,

    /// Cloudflare zone name (e.g. "example.com")
    #[arg(long)]
    zone: String,

    /// TLSA owner name (e.g. "_443._tcp.example.com")
    #[arg(long, required_unless_present = "json")]
    tlsa_name: Option<String>,

    /// TTL in seconds for created records
    #[arg(long, default_value_t = default_ttl())]
    ttl: u32,

    /// Cloudflare DNS API token
    #[arg(long, env)]
    cf_dns_api_token: String,

    /// Cloudflare zone API token
    #[arg(long, env)]
    cf_zone_api_token: String,

    /// Hex-encoded SHA-256 SPKI fingerprint of the current certificate key
    #[arg(long, required_unless_present = "json")]
    current_hash: Option<String>,

    /// Hex-encoded SHA-256 SPKI fingerprint of the pre-generated next key
    #[arg(long, required_unless_present = "json")]
    next_hash: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsaRecord {
    current_hash: String,
    next_hash: String,
    #[serde(default = "default_ttl")]
    ttl: u32,
}

fn default_ttl() -> u32 {
    3600
}

fn read_tlsa_records(path: &Path) -> Result<BTreeMap<String, TlsaRecord>> {
    let json = if path.as_os_str() == "-" {
        io::read_to_string(io::stdin())
    } else {
        fs::read_to_string(path)
    }
    .with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&json).with_context(|| format!("parse {}", path.display()))
}

#[derive(Deserialize)]
struct CfResponse<T> {
    result: T,
    success: bool,
    errors: Vec<CfError>,
}

#[derive(Deserialize, Debug)]
struct CfError {
    code: u32,
    message: String,
}

#[derive(Deserialize)]
struct CfZone {
    id: String,
}

#[derive(Deserialize)]
struct CfDnsRecord {
    id: String,
    data: Option<CfTlsaData>,
}

#[derive(Deserialize, Serialize)]
struct CfTlsaData {
    usage: u8,
    selector: u8,
    matching_type: u8,
    certificate: String,
}

#[derive(Serialize)]
struct CreateRecord<'a> {
    #[serde(rename = "type")]
    record_type: &'static str,
    name: &'a str,
    data: CfTlsaData,
    ttl: u32,
    proxied: bool,
}

struct CfClient {
    dns_token: String,
    zone_token: String,
    agent: Agent,
}

fn auth_header(token: &String) -> String {
    format!("Bearer {}", token)
}

impl CfClient {
    fn new(dns_token: String, zone_token: String) -> Self {
        Self {
            dns_token,
            zone_token,
            agent: Agent::new_with_defaults(),
        }
    }

    fn dns_auth_header(&self) -> String {
        auth_header(&self.dns_token)
    }

    fn zone_auth_header(&self) -> String {
        auth_header(&self.zone_token)
    }

    /// Resolve a zone name to its Cloudflare zone ID.
    fn zone_id(&self, zone: &str) -> Result<String> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones?name={}&status=active",
            zone
        );
        let mut response = self
            .agent
            .get(&url)
            .header("Authorization", &self.zone_auth_header())
            .call()
            .context("GET zones")?;

        let body: CfResponse<Vec<CfZone>> = response
            .body_mut()
            .read_json()
            .context("parse zones response")?;

        check_success(&body.errors, body.success)?;

        body.result
            .into_iter()
            .next()
            .map(|z| z.id)
            .ok_or_else(|| anyhow!("zone '{}' not found in Cloudflare account", zone))
    }

    /// List all TLSA DNS records for the given name.
    fn list_tlsa_records(&self, zone_id: &str, name: &str) -> Result<Vec<CfDnsRecord>> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/dns_records?type=TLSA&name={}&per_page=100",
            zone_id, name
        );
        let mut response = self
            .agent
            .get(&url)
            .header("Authorization", &self.dns_auth_header())
            .call()
            .context("GET dns_records")?;

        let body: CfResponse<Vec<CfDnsRecord>> = response
            .body_mut()
            .read_json()
            .context("parse dns_records response")?;

        check_success(&body.errors, body.success)?;
        Ok(body.result)
    }

    /// Create a TLSA 3 1 1 record.
    fn create_tlsa(&self, zone_id: &str, name: &str, certificate: &str, ttl: u32) -> Result<()> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
            zone_id
        );
        let body = CreateRecord {
            record_type: "TLSA",
            name,
            data: CfTlsaData {
                usage: 3,
                selector: 1,
                matching_type: 1,
                certificate: certificate.to_owned(),
            },
            ttl,
            proxied: false,
        };
        let mut response = self
            .agent
            .post(&url)
            .header("Authorization", &self.dns_auth_header())
            .send_json(serde_json::to_value(&body)?)
            .context("POST dns_records")?;

        let resp: CfResponse<serde_json::Value> = response
            .body_mut()
            .read_json()
            .context("parse create response")?;

        check_success(&resp.errors, resp.success)
    }

    /// Delete a DNS record by ID.
    fn delete_dns_record(&self, zone_id: &str, record_id: &str) -> Result<()> {
        let url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}",
            zone_id, record_id
        );
        let mut response = self
            .agent
            .delete(&url)
            .header("Authorization", &self.dns_auth_header())
            .call()
            .context("DELETE dns_record")?;

        let resp: CfResponse<serde_json::Value> = response
            .body_mut()
            .read_json()
            .context("parse delete response")?;

        check_success(&resp.errors, resp.success)
    }
}

fn check_success(errors: &[CfError], success: bool) -> Result<()> {
    if !success {
        let msgs: Vec<String> = errors
            .iter()
            .map(|e| format!("{}: {}", e.code, e.message))
            .collect();
        bail!("Cloudflare API error: {}", msgs.join("; "));
    }
    Ok(())
}

fn main() -> Result<()> {
    env_logger::init();

    let args = Args::parse();

    let tlsa_records = match args.json {
        Some(path) => read_tlsa_records(&path)?,
        None => BTreeMap::from([(
            args.tlsa_name.unwrap(),
            TlsaRecord {
                current_hash: args.current_hash.unwrap(),
                next_hash: args.next_hash.unwrap(),
                ttl: args.ttl,
            },
        )]),
    };

    let client = CfClient::new(args.cf_dns_api_token, args.cf_zone_api_token);

    let zone_id = client.zone_id(&args.zone)?;
    info!("resolved zone '{}' -> '{}'", args.zone, zone_id);

    for (name, record) in &tlsa_records {
        sync(&client, &zone_id, name, record).with_context(|| format!("TLSA name '{}'", name))?;
    }

    Ok(())
}

fn sync(client: &CfClient, zone_id: &str, name: &str, record: &TlsaRecord) -> Result<()> {
    // Normalise hashes to lowercase so comparisons are case-insensitive.
    let current_hash = record.current_hash.to_lowercase();
    let next_hash = record.next_hash.to_lowercase();

    info!("{}: current SPKI hash: {}", name, current_hash);
    info!("{}: next SPKI hash: {}", name, next_hash);

    // Build a map of existing 3 1 1 records: lowercase(certificate) -> record_id.
    let existing = client.list_tlsa_records(zone_id, name)?;
    let mut published: HashMap<String, String> = HashMap::new();
    for rec in existing {
        if let Some(data) = rec.data
            && data.usage == 3
            && data.selector == 1
            && data.matching_type == 1
        {
            published.insert(data.certificate.to_lowercase(), rec.id);
        }
    }

    // Publish current and next hashes if not yet present.
    for hash in [&current_hash, &next_hash] {
        if published.contains_key(hash) {
            info!("{}: already published: {}", name, hash);
        } else {
            info!("{}: publishing TLSA record: {}", name, hash);
            client.create_tlsa(zone_id, name, hash, record.ttl)?;
        }
    }

    // Remove stale 3 1 1 records (neither current nor next).
    for (hash, record_id) in &published {
        if hash != &current_hash && hash != &next_hash {
            warn!(
                "{}: removing stale TLSA record (hash {}, id {})",
                name, hash, record_id
            );
            client.delete_dns_record(zone_id, record_id)?;
        }
    }

    Ok(())
}
