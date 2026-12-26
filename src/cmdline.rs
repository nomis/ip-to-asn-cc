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

use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, clap::Parser)]
#[command(
	about = "IP to ASN/country lookups using RIR databases",
	help_template = "{before-help}{usage-heading} {usage}\n{about-section}\n{all-args}{after-help}"
)]
pub struct Args {
	/// Database directory
	#[arg(value_names = ["PATH"])]
	pub database: PathBuf,

	/// Lookup IP address
	#[arg(short, long, value_names = ["ADDRESS"],
		value_parser = |s: &str| IpAddr::from_str(s),
	)]
	pub lookup: Option<IpAddr>,

	/// Debug logging
	#[arg(short, long, action = clap::ArgAction::Count)]
	pub debug: u8,
}
