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

mod cmdline;
mod database;
mod download;
mod files;

use anyhow::Error;
use clap::Parser;
use cmdline::{Action, Args};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::{io::stdout, net::IpAddr};
use tabular::{Row, Table};

fn lookup(path: impl AsRef<Path>, ip_address: &IpAddr) -> Result<(), Error> {
	let lookup = database::lookup(path, ip_address)?;
	let mut table = Table::new("{:<} {:<}");
	let mut first = true;

	for country in lookup.country {
		if !first {
			table.add_heading("");
		}
		first = false;

		table.add_row(
			Row::new()
				.with_cell(if country.address.is_ipv6() {
					"inet6num:"
				} else {
					"inetnum:"
				})
				.with_cell(format!("{}/{}", country.address, country.subnet)),
		);
		table.add_row(Row::new().with_cell("country:").with_cell(country.code));
	}

	for asn in lookup.asn {
		if !first {
			table.add_heading("");
		}
		first = false;

		table.add_row(
			Row::new()
				.with_cell(if asn.address.is_ipv6() {
					"route6:"
				} else {
					"route:"
				})
				.with_cell(format!("{}/{}", asn.address, asn.subnet)),
		);
		table.add_row(
			Row::new()
				.with_cell("origin:")
				.with_cell(format!("AS{}", asn.origin)),
		);
		table.add_row(Row::new().with_cell("peers:").with_cell(asn.peer_count));
	}

	stdout().write_all(table.to_string().as_bytes())?;

	Ok(())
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
		Action::Build(_) => database::build(&args.database),
		Action::Update(_) => {
			download::all_files(&args.database).and_then(|_| database::build(&args.database))
		}
		Action::Lookup(lookup_args) => lookup(&args.database, &lookup_args.address),
	} {
		Ok(_) => ExitCode::SUCCESS,

		Err(err) => {
			log::error!("{}", err);
			ExitCode::FAILURE
		}
	}
}
