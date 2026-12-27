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

mod cmdline;
mod database;
mod download;
mod files;

use anyhow::Error;
use clap::Parser;
use cmdline::{Action, Args};
use database::{Ip4Database, Ip6Database};
use std::net::IpAddr;
use std::path::Path;
use std::process::ExitCode;

fn lookup(path: impl AsRef<Path>, ip_address: &IpAddr) -> Result<(), Error> {
	let ip_address = ip_address.to_canonical();
	let mut path = path.as_ref().to_owned();

	match ip_address {
		IpAddr::V4(ipv4_address) => {
			path.push(files::IP4_DATABASE);
			Ip4Database::new(&path)?.lookup(&ipv4_address)
		}

		IpAddr::V6(ipv6_address) => {
			path.push(files::IP6_DATABASE);
			Ip6Database::new(&path)?.lookup(&ipv6_address)
		}
	}
	.map(|lookup| {
		let country = match lookup.country {
			Some(country) => country,
			None => "ZZ".to_owned(),
		};
		let asns = lookup
			.asn
			.iter()
			.map(|asn| format!("AS{}", asn))
			.collect::<Vec<String>>()
			.join(" ");

		println!("{}\t{}", country, asns);
	})
}

fn main() -> ExitCode {
	let args = Args::parse();

	stderrlog::new()
		.module(module_path!())
		.verbosity(usize::from(args.debug) + 2)
		.timestamp(stderrlog::Timestamp::Millisecond)
		.init()
		.unwrap();

	match match args.action {
		Action::Download(_) => download::all_files(&args.database),
		Action::Lookup(lookup_args) => lookup(&args.database, &lookup_args.address),
	} {
		Ok(_) => ExitCode::SUCCESS,

		Err(err) => {
			log::error!("{}", err);
			ExitCode::FAILURE
		}
	}
}
