/*
 * ip-to-asn-cc - IP to ASN/country lookups using RIR databases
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

use anyhow::{Error, anyhow, bail};
use log::trace;
use std::{
	cmp::min,
	fs::File,
	io::{BufRead, BufReader},
	net::{IpAddr, Ipv4Addr},
	path::Path,
	str::FromStr,
};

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
	filename: "riswhoisdump.IPv4.zst",
};
const IP6_RISWHOIS_DUMP: DataFile = DataFile::RISwhois {
	url: "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz",
	filename: "riswhoisdump.IPv6.zst",
};

const DELEGATED_AFRINIC: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
	filename: "delegated-afrinic-extended-latest.zst",
};
const DELEGATED_APNIC: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.apnic.net/pub/apnic/stats/apnic/delegated-apnic-extended-latest",
	filename: "delegated-apnic-extended-latest.zst",
};
const DELEGATED_ARIN: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
	filename: "delegated-arin-extended-latest.zst",
};
const DELEGATED_LACNIC: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
	filename: "delegated-lacnic-extended-latest.zst",
};
const DELEGATED_RIPE: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.ripe.net/ripe/stats/delegated-ripencc-extended-latest",
	filename: "delegated-ripencc-extended-latest.zst",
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

pub const IP4_DATABASE: &str = "ip-to-asn-cc_0_IPv4.db";
pub const IP6_DATABASE: &str = "ip-to-asn-cc_0_IPv6.db";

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
	let file =
		File::open(&filename).map_err(|err| anyhow!("{}: open: {err}", filename.display()))?;
	let file = zstd::stream::read::Decoder::new(file)
		.map_err(|err| anyhow!("{}: read: {err}", filename.display()))?;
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
					count: Some(min(count, u16::MAX as u32) as u16),
					asn: Some(origin),
					country_code: None,
				})
				.map_err(|err| {
					anyhow!(
						"{}:{line_number}: error: {line:?} ({err})",
						filename.display()
					)
				})?;
			}
		}
		line.clear();
	}

	Ok(())
}

#[derive(Debug)]
struct Ipv4Range {
	start: u32,
	count: u32,
}

impl Ipv4Range {
	fn new(start_address: &Ipv4Addr, count: u32) -> Result<Self, Error> {
		let start = start_address.to_bits();

		if count > 0 {
			start
				.checked_add(count - 1)
				.ok_or_else(|| anyhow!("Too many addresses"))?;
		}

		trace!("Ipv4Range: {start_address:?}+{count}");

		Ok(Self { start, count })
	}
}

impl Iterator for Ipv4Range {
	type Item = (Ipv4Addr, u8);

	fn next(&mut self) -> Option<(Ipv4Addr, u8)> {
		match self.count.highest_one() {
			// 31..=0
			Some(largest_bit) => {
				// 32..=0
				let available_bits = self.start.trailing_zeros();
				let next_bit = min(largest_bit, available_bits);
				let next_count = 1 << next_bit;
				let start_address = Ipv4Addr::from_bits(self.start);
				let subnet = (32 - next_bit) as u8;

				self.start += next_count;
				self.count -= next_count;

				trace!("Ipv4Range: {start_address:?}/{subnet}");
				Some((start_address, subnet))
			}

			None => None,
		}
	}

	fn size_hint(&self) -> (usize, Option<usize>) {
		(min(1, self.count as usize), Some(self.count as usize))
	}
}

fn read_rir_delegated_extended(
	path: impl AsRef<Path>,
	filename: &'static str,
	f: &mut impl FnMut(&DataRecord) -> Result<(), Error>,
) -> Result<(), Error> {
	let filename = path.as_ref().join(filename);
	let file =
		File::open(&filename).map_err(|err| anyhow!("{}: open: {err}", filename.display()))?;
	let file = zstd::stream::read::Decoder::new(file)
		.map_err(|err| anyhow!("{}: read: {err}", filename.display()))?;
	let mut file = csv::ReaderBuilder::new()
		.has_headers(false)
		.delimiter(b'|')
		.quoting(false)
		.comment(Some(b'#'))
		.flexible(true)
		.from_reader(file);
	let mut header = csv::StringRecord::new();

	if !file
		.read_record(&mut header)
		.map_err(|err| anyhow!("{}: read: {err}", filename.display()))?
	{
		bail!(
			"{}:{}: missing header",
			filename.display(),
			header.position().unwrap().line()
		);
	}

	if let Some(version) = header.get(0) {
		if version != "2" && !version.starts_with("2.") {
			bail!(
				"{}:{}: unsupported version",
				filename.display(),
				header.position().unwrap().line()
			);
		}
	} else {
		bail!(
			"{}:{}: missing version",
			filename.display(),
			header.position().unwrap().line()
		);
	}

	let registry = header.get(1);

	if registry.is_none() {
		bail!(
			"{}:{}: missing registry",
			filename.display(),
			header.position().unwrap().line()
		);
	}

	for row in file.records() {
		let row = row.map_err(|err| anyhow!("{}: read: {err}", filename.display()))?;

		if row.get(0) != registry {
			bail!(
				"{}:{}: registry mismatch",
				filename.display(),
				row.position().unwrap().line()
			);
		}

		if let Some(record_type) = row.get(2) {
			match record_type {
				"ipv4" | "ipv6" => {
					let country = row.get(1).ok_or_else(|| {
						anyhow!(
							"{}:{}: missing country",
							filename.display(),
							row.position().unwrap().line()
						)
					})?;

					if country == "*" {
						continue;
					}

					let country = country.as_bytes();
					let start_address = IpAddr::from_str(row.get(3).ok_or_else(|| {
						anyhow!(
							"{}:{}: missing start address",
							filename.display(),
							row.position().unwrap().line()
						)
					})?)
					.map_err(|err| {
						anyhow!(
							"{}:{}: invalid IP address: {err}",
							filename.display(),
							row.position().unwrap().line()
						)
					})?;
					let address_range = row
						.get(4)
						.ok_or_else(|| {
							anyhow!(
								"{}:{}: missing address range",
								filename.display(),
								row.position().unwrap().line()
							)
						})?
						.parse::<u32>()
						.map_err(|err| {
							anyhow!(
								"{}:{}: invalid address range: {err}",
								filename.display(),
								row.position().unwrap().line()
							)
						})?;
					let status = row.get(6).ok_or_else(|| {
						anyhow!(
							"{}:{}: missing status",
							filename.display(),
							row.position().unwrap().line()
						)
					})?;

					if country.is_empty() || status == "reserved" {
						continue;
					}

					if country.len() != 2
						|| country[0] < b'A'
						|| country[0] > b'Z'
						|| country[1] < b'A'
						|| country[1] > b'Z'
					{
						bail!(
							"{}:{}: invalid country",
							filename.display(),
							row.position().unwrap().line()
						);
					}

					let country: [u8; 2] = country.try_into()?;

					match start_address {
						IpAddr::V4(ipv4_start_address) if record_type == "ipv4" => {
							for (ip_address, subnet) in
								Ipv4Range::new(&ipv4_start_address, address_range).map_err(
									|err| {
										anyhow!(
											"{}:{}: invalid IP address range: {err}",
											filename.display(),
											row.position().unwrap().line()
										)
									},
								)? {
								f(&DataRecord {
									ip_address: ip_address.into(),
									subnet,
									count: None,
									asn: None,
									country_code: Some(country),
								})
								.map_err(|err: Error| {
									anyhow!(
										"{}:{}: error: {row:?} ({err})",
										filename.display(),
										row.position().unwrap().line()
									)
								})?;
							}
						}

						IpAddr::V6(_) if record_type == "ipv6" => {
							let subnet = u8::try_from(address_range).map_err(|err| {
								anyhow!(
									"{}:{}: invalid IP subnet: {err}",
									filename.display(),
									row.position().unwrap().line()
								)
							})?;

							f(&DataRecord {
								ip_address: start_address,
								subnet,
								count: None,
								asn: None,
								country_code: Some(country),
							})
							.map_err(|err: Error| {
								anyhow!(
									"{}:{}: error: {row:?} ({err})",
									filename.display(),
									row.position().unwrap().line()
								)
							})?;
						}

						_ => {
							bail!(
								"{}:{}: invalid IP address",
								filename.display(),
								row.position().unwrap().line()
							);
						}
					}
				}

				_ => {}
			};
		} else {
			bail!(
				"{}:{}: missing type",
				filename.display(),
				row.position().unwrap().line()
			);
		}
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
