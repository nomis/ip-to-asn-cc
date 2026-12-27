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

use anyhow::{Error, anyhow};
use arrayvec::ArrayVec;
use core::slice;
use duplicate::duplicate_item;
use log::{Level, debug, log_enabled, trace};
use memmap2::{Advice, Mmap};
use static_assertions::const_assert_eq;
use std::cmp::{Ordering, Reverse};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::{collections::HashSet, fs::File};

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
#[derive(derive_more::Debug)]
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
	pub fn new(address: ip_addr_type, subnet: u8) -> Self {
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

pub struct Ip4Database<'a> {
	#[allow(unused)]
	map: Mmap,
	records: &'a [Ip4Record],
}

pub struct Ip6Database<'a> {
	#[allow(unused)]
	map: Mmap,
	records: &'a [Ip6Record],
}

#[derive(Debug)]
pub struct IpLookup {
	pub asn: Vec<u32>,
	pub country: Option<String>,
}

#[duplicate_item(
	db_type ip_addr_type record_type ip_net_type cidr_max cidr_from cidr_to;
	[Ip4Database<'_>] [Ipv4Addr] [Ip4Record] [Ip4Net] [32] [7] [24];
	[Ip6Database<'_>] [Ipv6Addr] [Ip6Record] [Ip6Net] [128] [8] [64];
)]
impl db_type {
	pub fn new(path: impl AsRef<Path>) -> Result<Self, Error> {
		let file =
			File::open(&path).map_err(|err| anyhow!("{}: open: {err}", path.as_ref().display()))?;
		let map = unsafe {
			Mmap::map(&file).map_err(|err| anyhow!("{}: mmap: {err}", path.as_ref().display()))?
		};

		map.advise(Advice::DontDump)?;
		map.advise(Advice::NoHugePage)?;
		map.advise(Advice::Random)?;
		map.advise(Advice::WillNeed)?;

		let records = unsafe {
			slice::from_raw_parts(
				map.as_ref().as_ptr().cast::<record_type>(),
				map.len() / size_of::<record_type>(),
			)
		};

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
		if let Ok(index) = self
			.records
			.binary_search_by(|v| v.partial_cmp(ip_net).unwrap())
		{
			let before = self
				.records
				.iter()
				.take(index + 1)
				.rev()
				.take_while(|record| *record == ip_net);
			let after = self
				.records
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

	pub fn lookup(&self, ip_address: &ip_addr_type) -> Result<IpLookup, Error> {
		let mut asns = Vec::<u32>::new();
		let mut country: Option<String> = None;
		let mut unique_asns = HashSet::<u32>::new();

		self.for_matches(ip_address, &mut |record| match record.data() {
			Some(IpData::AutonomousSystemNumber(number)) => {
				if !unique_asns.contains(&number) {
					asns.push(number);
					unique_asns.insert(number);
				}
			}

			#[allow(clippy::collapsible_match)]
			Some(IpData::CountryCode(code)) => {
				if country.is_none() {
					country = Some(code);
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
