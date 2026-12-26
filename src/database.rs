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

use anyhow::Error;
use duplicate::duplicate_item;
use memmap2::{Advice, Mmap};
use more_asserts::assert_lt;
use static_assertions::const_assert_eq;
use std::fs::File;
#[allow(unused_imports)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug)]
enum IpData {
	AutonomousSystemNumber(u32),
	CountryCode(String),
}

#[derive(derive_more::Debug)]
#[repr(C, align(4))]
struct Ip4Record {
	#[debug("{:?}/{}", Ipv4Addr::from_bits(u32::from_be(*address)), subnet)]
	address: u32,
	#[debug(skip)]
	subnet: u8,
	#[debug(skip)]
	flags: u8,
	count: u16,
	#[debug("{:?}", self.data())]
	data: u32,
}

const_assert_eq!(size_of::<Ip4Record>(), 12);

#[derive(derive_more::Debug)]
#[repr(C, align(8))]
struct Ip6Record {
	#[debug("{:?}/{}", Ipv6Addr::from_bits(
		(u64::from_be(address[0]) as u128) << 64
			| u64::from_be(address[1]) as u128), subnet)]
	address: [u64; 2],
	#[debug(skip)]
	subnet: u8,
	#[debug(skip)]
	flags: u8,
	count: u16,
	#[debug("{:?}", self.data())]
	data: u32,
}

const_assert_eq!(size_of::<Ip6Record>(), 24);

#[duplicate_item(
	record_type;
	[Ip4Record];
	[Ip6Record];
)]
impl record_type {
	fn data(&self) -> Option<IpData> {
		match self.flags {
			0 => Some(IpData::AutonomousSystemNumber(self.data)),
			1 => Some(IpData::CountryCode(
				((self.data >> 8) as u8 as char).to_string()
					+ &(self.data as u8 as char).to_string(),
			)),
			_ => None,
		}
	}
}

pub struct Ip4Database {
	#[allow(unused)]
	map: Mmap,
	total: usize,
	records: *const Ip4Record,
}

pub struct Ip6Database {
	#[allow(unused)]
	map: Mmap,
	total: usize,
	records: *const Ip6Record,
}

#[derive(Debug)]
pub struct IpLookup {
	pub asn: Vec<u32>,
	pub country: Option<String>,
}

#[duplicate_item(
	db_type ip_addr_type record_type;
	[Ip4Database] [Ipv4Addr] [Ip4Record];
	[Ip6Database] [Ipv6Addr] [Ip6Record];
)]
impl db_type {
	pub fn new(path: impl AsRef<Path>) -> Result<Self, Error> {
		let map = unsafe { Mmap::map(&File::open(path)?)? };

		map.advise(Advice::DontDump)?;
		map.advise(Advice::NoHugePage)?;
		map.advise(Advice::Random)?;
		map.advise(Advice::WillNeed)?;

		let total = map.len() / size_of::<record_type>();
		let records = map.as_ref().as_ptr().cast::<record_type>();

		Ok(Self {
			map,
			total,
			records,
		})
	}

	fn record(&self, at: usize) -> Result<record_type, Error> {
		assert_lt!(
			at,
			self.total,
			"Record {} out of range 0-{}",
			at,
			self.total
		);
		Ok(unsafe { self.records.wrapping_add(at).read() })
	}

	fn for_matches(
		&self,
		ip_address: &ip_addr_type,
		mut f: impl FnMut(&record_type),
	) -> Result<(), Error> {
		f(&self.record(0)?);
		f(&self.record(200)?);

		Ok(())
	}

	pub fn lookup(&self, ip_address: &ip_addr_type) -> Result<IpLookup, Error> {
		let mut asns = Vec::<u32>::new();
		let mut country: Option<String> = None;
		self.for_matches(ip_address, |record| match record.data() {
			Some(IpData::AutonomousSystemNumber(number)) => asns.push(number),

			#[allow(clippy::collapsible_match)]
			Some(IpData::CountryCode(code)) => {
				if country.is_none() {
					country = Some(code)
				}
			}

			None => {}
		})?;

		Ok(IpLookup {
			asn: asns,
			country: None,
		})
	}
}
