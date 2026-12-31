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
use arrayvec::ArrayVec;
use core::slice;
use duplicate::duplicate_item;
use log::{Level, debug, log_enabled, trace};
use memmap2::{Advice, Mmap};
use static_assertions::const_assert_eq;
use std::cmp::{Ordering, Reverse};
use std::fs::{Permissions, remove_file};
use std::io::{BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::{collections::HashSet, fs::File};

use crate::files::{IP4_DATABASE, IP6_DATABASE};

#[derive(Debug)]
enum IpData {
	AutonomousSystemNumber(u32),
	CountryCode(String),
}

#[duplicate_item(
	record_type ip_addr_type ip_addr_bytes;
	[Ip4Record] [Ipv4Addr] [4];
	[Ip6Record] [Ipv6Addr] [16];
)]
#[derive(derive_more::Debug, PartialEq, Eq)]
#[repr(C, align(4))]
struct record_type {
	#[debug("{:?}/{}", ip_addr_type::from_octets(*address), subnet)]
	address: [u8; ip_addr_bytes],
	#[debug(skip)]
	subnet: u8,
	#[debug(skip)]
	flags: u8,
	count: u16,
	#[debug("{:?}", self.data())]
	data: u32,
}

const_assert_eq!(size_of::<Ip4Record>(), 12);
const_assert_eq!(size_of::<Ip6Record>(), 24);

#[duplicate_item(record_type; [Ip4Record]; [Ip6Record])]
impl PartialOrd for record_type {
	fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
		Some(self.cmp(other))
	}
}

#[duplicate_item(record_type; [Ip4Record]; [Ip6Record])]
impl Ord for record_type {
	fn cmp(&self, other: &Self) -> Ordering {
		match self.subnet.cmp(&other.subnet) {
			Ordering::Equal => self.address.cmp(&other.address),
			ord => ord,
		}
	}
}

#[duplicate_item(record_type; [Ip4Record]; [Ip6Record])]
impl record_type {
	fn data(&self) -> Option<IpData> {
		match self.flags {
			0 => Some(IpData::AutonomousSystemNumber(self.data)),
			1 => {
				let mut code = String::with_capacity(2);

				code.push((self.data >> 8) as u8 as char);
				code.push(self.data as u8 as char);

				Some(IpData::CountryCode(code))
			}
			_ => None,
		}
	}
}

#[duplicate_item(
	ip_net_type ip_addr_bytes ip_addr_type;
	[Ip4Net] [4] [Ipv4Addr];
	[Ip6Net] [16] [Ipv6Addr];
)]
#[derive(derive_more::Debug)]
struct ip_net_type {
	#[debug("{:?}/{}", ip_addr_type::from_octets(*address), subnet)]
	address: [u8; ip_addr_bytes],
	#[debug(skip)]
	subnet: u8,
}

#[duplicate_item(ip_addr_type ip_net_type; [Ipv4Addr] [Ip4Net]; [Ipv6Addr] [Ip6Net])]
impl ip_net_type {
	fn new(address: ip_addr_type, subnet: u8) -> Self {
		Self {
			address: address.octets(),
			subnet,
		}
	}
}

#[duplicate_item(record_type ip_net_type; [Ip4Record] [Ip4Net]; [Ip6Record] [Ip6Net])]
impl PartialEq<ip_net_type> for record_type {
	fn eq(&self, other: &ip_net_type) -> bool {
		self.address == other.address && self.subnet == other.subnet
	}
}

#[duplicate_item(record_type ip_net_type; [Ip4Record] [Ip4Net]; [Ip6Record] [Ip6Net])]
impl PartialOrd<ip_net_type> for record_type {
	fn partial_cmp(&self, other: &ip_net_type) -> Option<Ordering> {
		Some(
			self.address
				.cmp(&other.address)
				.then(self.subnet.cmp(&other.subnet)),
		)
	}
}

#[duplicate_item(
	db_type record_type cidr_max;
	[Ip4Database] [Ip4Record] [32];
	[Ip6Database] [Ip6Record] [128];
)]
#[derive(Debug)]
struct db_type<'a> {
	#[allow(unused)]
	map: Mmap,
	records: [&'a [record_type]; cidr_max + 1],
}

#[derive(Debug)]
pub struct IpLookup {
	pub asn: Vec<IpLookupAsn>,
	pub country: Vec<IpLookupCountry>,
}

#[derive(Debug)]
pub struct IpLookupAsn {
	pub address: IpAddr,
	pub subnet: u8,
	pub origin: u32,
	pub peer_count: u16,
}

#[derive(Debug)]
pub struct IpLookupCountry {
	pub address: IpAddr,
	pub subnet: u8,
	pub code: String,
}

// RIR delegations can go below /24 for IPv4 assignments
#[duplicate_item(
	db_type db_file ip_addr_type record_type ip_net_type cidr_max cidr_from cidr_to cidr_to_asn;
	[Ip4Database<'_>] [IP4_DATABASE] [Ipv4Addr] [Ip4Record] [Ip4Net] [32] [7] [32] [24];
	[Ip6Database<'_>] [IP6_DATABASE] [Ipv6Addr] [Ip6Record] [Ip6Net] [128] [8] [64] [64];
)]
impl db_type {
	fn new(path: impl AsRef<Path>) -> Result<Self, Error> {
		let file =
			File::open(&path).map_err(|err| anyhow!("{}: open: {err}", path.as_ref().display()))?;
		let map = unsafe {
			Mmap::map(&file).map_err(|err| anyhow!("{}: mmap: {err}", path.as_ref().display()))?
		};

		map.advise(Advice::DontDump)?;
		map.advise(Advice::NoHugePage)?;
		map.advise(Advice::Random)?;

		let index_size = size_of::<u32>() * (cidr_max + 1);
		let records_len = map
			.len()
			.checked_sub(index_size)
			.ok_or_else(|| anyhow!("{}: file too short", path.as_ref().display()))?
			/ size_of::<record_type>();

		let subnet_indexes =
			unsafe { slice::from_raw_parts(map.as_ref().as_ptr().cast::<u32>(), cidr_max + 1) };
		let all_records = unsafe {
			slice::from_raw_parts(
				map.as_ref()
					.as_ptr()
					.wrapping_add(index_size)
					.cast::<record_type>(),
				records_len,
			)
		};
		let mut subnet_before = 0;
		let records = (0..=cidr_max)
			.map(|subnet| -> Result<_, Error> {
				let subnet_after = subnet_before + subnet_indexes[subnet] as usize;

				if subnet_before >= records_len || subnet_after > records_len {
					bail!(
						"{}: invalid subnet {subnet} range {subnet_before}..{subnet_after}",
						path.as_ref().display()
					);
				}

				let subnet_records = &all_records[subnet_before..subnet_after];

				trace!(
					"database: /{subnet}: {} [{subnet_before}..{subnet_after}]",
					subnet_records.len()
				);

				subnet_before += subnet_indexes[subnet] as usize;
				Ok(subnet_records)
			})
			.collect::<Result<ArrayVec<_, { cidr_max + 1 }>, _>>()?
			.into_inner()
			.unwrap();

		Ok(Self { map, records })
	}

	fn ip_address_mask_nets(ip_address: &ip_addr_type) -> [ip_net_type; cidr_to + 1] {
		let mut octets = ip_address.octets();
		let mut ip_nets = ArrayVec::<ip_net_type, { cidr_to + 1 }>::new();

		for subnet in (0..=cidr_max).rev() {
			if subnet < cidr_max {
				let shift_bits = 8 - (subnet as u32 % 8);

				octets[subnet / 8] = octets[subnet / 8]
					.unbounded_shr(shift_bits)
					.unbounded_shl(shift_bits);
			}

			if subnet <= cidr_to {
				let ip_net = ip_net_type::new(ip_addr_type::from_octets(octets), subnet as u8);

				trace!("ip_address_mask_nets: [{subnet}]={ip_net:?}");

				ip_nets.push(ip_net);
			}
		}

		let mut ip_nets = ip_nets.into_inner().unwrap();
		ip_nets.reverse();
		ip_nets
	}

	fn for_matches(
		&self,
		ip_address: &ip_addr_type,
		f: &mut impl FnMut(&record_type),
	) -> Result<(), Error> {
		let ip_addresses = Self::ip_address_mask_nets(ip_address);

		#[allow(clippy::needless_range_loop)]
		for subnet in (cidr_from..=cidr_to).rev() {
			self.for_matches_one_subnet(&ip_addresses[subnet], f)?;
		}

		Ok(())
	}

	fn for_matches_one_subnet(
		&self,
		ip_net: &ip_net_type,
		f: &mut impl FnMut(&record_type),
	) -> Result<(), Error> {
		let records = self.records[ip_net.subnet as usize];

		if let Ok(index) = records.binary_search_by(|v| v.partial_cmp(ip_net).unwrap()) {
			let before = records
				.iter()
				.take(index + 1)
				.rev()
				.take_while(|record| *record == ip_net);
			let after = records
				.iter()
				.skip(index + 1)
				.take_while(|record| *record == ip_net);
			let mut records = before.chain(after).collect::<Vec<&record_type>>();

			if log_enabled!(Level::Debug) {
				for record in &records {
					debug!("for_matches_one_subnet: {record:?}");
				}
			}

			records.sort_by_key(|v| (v.flags, Reverse(v.count), v.data));

			for record in records {
				f(record);
			}
		}

		Ok(())
	}

	fn lookup(&self, ip_address: &ip_addr_type) -> Result<IpLookup, Error> {
		let mut asns = Vec::<IpLookupAsn>::new();
		let mut countries = Vec::<IpLookupCountry>::new();
		let mut unique_asns = HashSet::<u32>::new();
		let mut unique_countries = HashSet::<String>::new();

		self.for_matches(ip_address, &mut |record| match record.data() {
			Some(IpData::AutonomousSystemNumber(number)) => {
				if record.subnet <= cidr_to_asn && !unique_asns.contains(&number) {
					let asn = IpLookupAsn {
						address: ip_addr_type::from_octets(record.address).into(),
						subnet: record.subnet,
						origin: number,
						peer_count: record.count,
					};

					asns.push(asn);
					unique_asns.insert(number);
				}
			}

			#[allow(clippy::collapsible_match)]
			Some(IpData::CountryCode(code)) => {
				if !unique_countries.contains(&code) {
					let country = IpLookupCountry {
						address: ip_addr_type::from_octets(record.address).into(),
						subnet: record.subnet,
						code: code.clone(),
					};

					countries.push(country);
					unique_countries.insert(code);
				}
			}

			None => {}
		})?;

		Ok(IpLookup {
			asn: asns,
			country: countries,
		})
	}

	fn write(path: impl AsRef<Path>, mut records: Vec<record_type>) -> Result<(), Error> {
		let filename = path.as_ref().join(db_file);
		let temp_filename = path.as_ref().join(format!("{}.new", db_file));
		let _ = remove_file(&temp_filename);
		let temp_file = tempfile::Builder::new()
			.prefix(&temp_filename)
			.suffix("")
			.rand_bytes(0)
			.permissions(Permissions::from_mode(0o666))
			.tempfile()
			.map_err(|err| anyhow!("{}: open: {err}", temp_filename.display()))?;
		let mut file = BufWriter::new(&temp_file);
		let mut subnet_indexes = [0_u32; cidr_max + 1];

		records.sort();

		for record in &records {
			subnet_indexes[record.subnet as usize] += 1;
		}

		file.write_all(unsafe {
			slice::from_raw_parts(
				(&subnet_indexes as *const u32) as *const u8,
				size_of::<u32>() * subnet_indexes.len(),
			)
		})
		.map_err(|err| anyhow!("{}: write: {err}", temp_filename.display()))?;

		for record in records {
			file.write_all(unsafe {
				slice::from_raw_parts(
					(&record as *const record_type) as *const u8,
					size_of::<record_type>(),
				)
			})
			.map_err(|err| anyhow!("{}: write: {err}", temp_filename.display()))?;
		}

		file.flush()
			.map_err(|err| anyhow!("{}: flush: {err}", temp_filename.display()))?;

		drop(file);
		temp_file
			.persist(&filename)
			.map_err(|err| anyhow!("{}: rename: {err}", temp_filename.display()))?;

		Ok(())
	}
}

pub fn lookup(path: impl AsRef<Path>, ip_address: &IpAddr) -> Result<IpLookup, Error> {
	let ip_address = ip_address.to_canonical();
	let mut path = path.as_ref().to_owned();

	match ip_address {
		IpAddr::V4(ipv4_address) => {
			path.push(IP4_DATABASE);
			Ip4Database::new(&path)?.lookup(&ipv4_address)
		}

		IpAddr::V6(ipv6_address) => {
			path.push(IP6_DATABASE);
			Ip6Database::new(&path)?.lookup(&ipv6_address)
		}
	}
}

pub fn build(path: impl AsRef<Path>) -> Result<(), Error> {
	let mut ip4_records = Vec::<Ip4Record>::new();
	let mut ip6_records = Vec::<Ip6Record>::new();

	crate::files::read(&path, &mut |record| -> Result<(), Error> {
		let (flags, data) = if let Some(asn) = record.asn {
			(0, asn)
		} else if let Some(code) = record.country_code {
			(1, (code[0] as u32).unbounded_shl(8) | code[1] as u32)
		} else {
			return Ok(());
		};

		match record.ip_address {
			IpAddr::V4(ipv4_address) => {
				let record = Ip4Record {
					address: ipv4_address.octets(),
					subnet: record.subnet,
					flags,
					count: record.count.unwrap_or_default(),
					data,
				};

				ip4_records.push(record);
			}

			IpAddr::V6(ipv6_address) => {
				let record = Ip6Record {
					address: ipv6_address.octets(),
					subnet: record.subnet,
					flags,
					count: record.count.unwrap_or_default(),
					data,
				};

				ip6_records.push(record);
			}
		}

		Ok(())
	})?;

	Ip4Database::write(&path, ip4_records)?;
	Ip6Database::write(&path, ip6_records)?;

	Ok(())
}
