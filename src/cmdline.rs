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

use clap::builder::OsStr;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, clap::Parser)]
#[command(
	about = clap::crate_description!(),
	author = clap::crate_authors!(", "),
	help_template = "{before-help}{usage-heading} {usage}\n{about-section}\n{all-args}{after-help}",
		version = match env!("VERGEN_GIT_DESCRIBE") {
		"" | "VERGEN_IDEMPOTENT_OUTPUT" => clap::crate_version!(),
		value => env!("VERGEN_GIT_DESCRIBE"),
	}.to_owned() + "\n"
	+ "Copyright " + env!("COPYRIGHT_YEARS") + "  " + clap::crate_authors!(", ") + "\n"
	+ "Licence GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
	+ "This program comes with ABSOLUTELY NO WARRANTY, to the extent permitted by law.\n"
	+ "This is free software: you are free to change and redistribute it.",
)]
pub struct Args {
	/// Action to perform
	#[command(subcommand)]
	pub action: Action,

	/// Database directory
	#[arg(long = "db", value_names = ["PATH"], default_value = &default_database_path())]
	pub database: PathBuf,

	/// Debug logging
	#[arg(short, long, action = clap::ArgAction::Count)]
	pub debug: u8,
}

#[derive(Debug, clap::Subcommand)]
pub enum Action {
	/// Download network data
	Download(DownloadArgs),

	/// Build database
	Build(BuildArgs),

	/// Download network data and build database
	Update(UpdateArgs),

	/// Lookup the ASN and country code for an IP address
	Lookup(LookupArgs),
}

#[derive(Debug, clap::Args)]
pub struct DownloadArgs;

#[derive(Debug, clap::Args)]
pub struct BuildArgs;

#[derive(Debug, clap::Args)]
pub struct UpdateArgs;

#[derive(Debug, clap::Args)]
pub struct LookupArgs {
	/// IP address
	#[arg(value_names = ["ADDRESS"], value_parser = |s: &str| IpAddr::from_str(s))]
	pub address: IpAddr,
}

fn default_database_path() -> OsStr {
	xdg::BaseDirectories::with_prefix(env!("CARGO_CRATE_NAME").replace("_", "-"))
		.get_state_home()
		.unwrap_or(PathBuf::from("."))
		.as_os_str()
		.to_owned()
		.into()
}
