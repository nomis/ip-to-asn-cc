/*
 * Copyright 2026  Simon Arlott
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

use std::{
	fs::File,
	io::{BufRead, BufReader},
	net::IpAddr,
	path::Path,
	str::FromStr,
};

use anyhow::{Error, anyhow, bail};
use flate2::bufread::GzDecoder;

//pub struct SafeNewFile;

#[derive(Debug, Clone, Copy)]
pub enum DataFile {
	RISwhois {
		url: &'static str,
		filename: &'static str,
	},

	RIRdelegatedExtended {
		url: &'static str,
		filename: &'static str,
	},
}

#[derive(Debug)]
pub struct Download {
	pub url: &'static str,
	pub filename: &'static str,
}

impl From<&DataFile> for Download {
	fn from(value: &DataFile) -> Self {
		match value {
			DataFile::RISwhois { url, filename } => Self { url, filename },
			DataFile::RIRdelegatedExtended { url, filename } => Self { url, filename },
		}
	}
}

const IP4_RISWHOIS_DUMP: DataFile = DataFile::RISwhois {
	url: "https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz",
	filename: "riswhoisdump.IPv4.gz",
};
const IP6_RISWHOIS_DUMP: DataFile = DataFile::RISwhois {
	url: "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz",
	filename: "riswhoisdump.IPv6.gz",
};

const DELEGATED_AFRINIC: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
	filename: "delegated-afrinic-extended-latest",
};
const DELEGATED_APNIC: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.apnic.net/pub/apnic/stats/apnic/delegated-apnic-extended-latest",
	filename: "delegated-apnic-extended-latest",
};
const DELEGATED_ARIN: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
	filename: "delegated-arin-extended-latest",
};
const DELEGATED_LACNIC: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
	filename: "delegated-lacnic-extended-latest",
};
const DELEGATED_RIPE: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.ripe.net/ripe/stats/delegated-ripencc-extended-latest",
	filename: "delegated-ripencc-extended-latest",
};

pub const ALL_DATA_FILES: [DataFile; 7] = [
	IP4_RISWHOIS_DUMP,
	IP6_RISWHOIS_DUMP,
	DELEGATED_AFRINIC,
	DELEGATED_APNIC,
	DELEGATED_ARIN,
	DELEGATED_LACNIC,
	DELEGATED_RIPE,
];

pub const IP4_DATABASE: &str = "ip-to-asn-cc.IPv4.db";
pub const IP6_DATABASE: &str = "ip-to-asn-cc.IPv6.db";

#[derive(Debug)]
pub struct DataRecord {
	pub ip_address: IpAddr,
	pub subnet: u8,
	pub count: Option<u16>,
	pub asn: Option<u32>,
	pub country_code: Option<[u8; 2]>,
}

fn read_ris_whois_dump(
	path: impl AsRef<Path>,
	filename: &'static str,
	f: &mut impl FnMut(&DataRecord) -> Result<(), Error>,
) -> Result<(), Error> {
	let filename = path.as_ref().join(filename);
	let file = BufReader::new(
		File::open(&filename).map_err(|err| anyhow!("{}: open: {err}", filename.display()))?,
	);
	let file = GzDecoder::new(file);
	let mut file = BufReader::new(file);
	let mut line = String::new();
	let mut line_number: usize = 0;

	while file.read_line(&mut line)? > 0 {
		line_number += 1;
		if line.len() > 1 && !line.starts_with("%") {
			line.pop();

			let parts = line.split("\t").collect::<Vec<_>>();

			if parts.len() != 3 {
				bail!("{}:{line_number}: invalid: {line:?}", filename.display());
			}

			let prefix = parts[1].split("/").collect::<Vec<_>>();

			if prefix.len() != 2 {
				bail!(
					"{}:{line_number}: invalid IP network: {line:?}",
					filename.display()
				)
			}

			if parts[0].starts_with("{") && parts[0].ends_with("}") {
				// Previously advertised through these origins?
			} else {
				let origin = parts[0].parse::<u32>().map_err(|err| {
					anyhow!(
						"{}:{line_number}: invalid ASN: {line:?} ({err})",
						filename.display()
					)
				})?;
				let ip_address = IpAddr::from_str(prefix[0]).map_err(|err| {
					anyhow!(
						"{}:{line_number}: invalid IP address: {line:?} ({err})",
						filename.display()
					)
				})?;
				let subnet = prefix[1].parse::<u8>().map_err(|err| {
					anyhow!(
						"{}:{line_number}: invalid subnet: {line:?} ({err})",
						filename.display()
					)
				})?;
				let count = parts[2].parse::<u32>().map_err(|err| {
					anyhow!(
						"{}:{line_number}: invalid peer count: {line:?} ({err})",
						filename.display()
					)
				})?;

				f(&DataRecord {
					ip_address,
					subnet,
					count: Some(std::cmp::max(count, u16::MAX as u32) as u16),
					asn: Some(origin),
					country_code: None,
				})?;
			}
		}
		line.clear();
	}

	Ok(())
}

fn read_rir_delegated_extended(
	path: impl AsRef<Path>,
	filename: &'static str,
	f: &mut impl FnMut(&DataRecord) -> Result<(), Error>,
) -> Result<(), Error> {
	let filename = path.as_ref().join(filename);
	let mut file = BufReader::new(
		File::open(&filename).map_err(|err| anyhow!("{}: open: {err}", filename.display()))?,
	);
	let mut line = String::new();

	while file.read_line(&mut line)? > 0 {
		//println!("{}: {}", filename.display(), line.trim_suffix('\n'));
		line.clear();
	}

	Ok(())
}

pub fn read(
	path: impl AsRef<Path>,
	f: &mut impl FnMut(&DataRecord) -> Result<(), Error>,
) -> Result<(), Error> {
	for data_file in ALL_DATA_FILES {
		match data_file {
			DataFile::RISwhois { url: _, filename } => read_ris_whois_dump(&path, filename, f)?,

			DataFile::RIRdelegatedExtended { url: _, filename } => {
				read_rir_delegated_extended(&path, filename, f)?
			}
		}
	}

	Ok(())
}
