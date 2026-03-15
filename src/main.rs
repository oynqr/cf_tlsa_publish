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

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use log::{info, warn};
use serde::{Deserialize, Serialize};
use ureq::Agent;

/// Synchronise DANE TLSA 3 1 1 records for one name on Cloudflare DNS.
///
/// Publishes the current and next SPKI hashes as TLSA records and removes
/// any stale 3 1 1 records for the same owner name.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Cloudflare zone name (e.g. "example.com")
    #[arg(long)]
    zone: String,

    /// TLSA owner name (e.g. "_443._tcp.example.com")
    #[arg(long)]
    tlsa_name: String,

    /// TTL in seconds for created records
    #[arg(long, default_value_t = 3600)]
    ttl: u32,

    /// Path to a file containing the Cloudflare DNS API token (plain text)
    #[arg(long)]
    dns_token_file: PathBuf,

    /// Path to a file containing the Cloudflare zone API token (plain text)
    #[arg(long)]
    zone_token_file: PathBuf,

    /// Hex-encoded SHA-256 SPKI fingerprint of the current certificate key
    #[arg(long)]
    current_hash: String,

    /// Hex-encoded SHA-256 SPKI fingerprint of the pre-generated next key
    #[arg(long)]
    next_hash: String,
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

    // Read token from file; trim trailing whitespace so editors that append a
    // newline don't silently break authentication.
    let dns_token = std::fs::read_to_string(&args.dns_token_file)
        .with_context(|| format!("read token file {:?}", args.dns_token_file))?;
    let dns_token = dns_token.trim().to_owned();
    let zone_token = std::fs::read_to_string(&args.zone_token_file)
        .with_context(|| format!("read token file {:?}", args.zone_token_file))?;
    let zone_token = zone_token.trim().to_owned();

    // Normalise hashes to lowercase so comparisons are case-insensitive.
    let current_hash = args.current_hash.to_lowercase();
    let next_hash = args.next_hash.to_lowercase();

    info!("current SPKI hash: {}", current_hash);
    info!("next SPKI hash: {}", next_hash);

    let client = CfClient::new(dns_token, zone_token);

    let zone_id = client.zone_id(&args.zone)?;
    info!("resolved zone '{}' -> '{}'", args.zone, zone_id);

    // Build a map of existing 3 1 1 records: lowercase(certificate) -> record_id.
    let existing = client.list_tlsa_records(&zone_id, &args.tlsa_name)?;
    let mut published: HashMap<String, String> = HashMap::new();
    for rec in existing {
        if let Some(data) = rec.data {
            if data.usage == 3 && data.selector == 1 && data.matching_type == 1 {
                published.insert(data.certificate.to_lowercase(), rec.id);
            }
        }
    }

    // Publish current and next hashes if not yet present.
    for hash in [&current_hash, &next_hash] {
        if published.contains_key(hash) {
            info!("already published: {}", hash);
        } else {
            info!("publishing TLSA record: {}", hash);
            client.create_tlsa(&zone_id, &args.tlsa_name, hash, args.ttl)?;
        }
    }

    // Remove stale 3 1 1 records (neither current nor next).
    for (hash, record_id) in &published {
        if hash != &current_hash && hash != &next_hash {
            warn!(
                "removing stale TLSA record (hash {}, id {})",
                hash, record_id
            );
            client.delete_dns_record(&zone_id, record_id)?;
        }
    }

    Ok(())
}
