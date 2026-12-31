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

use std::fs::{Permissions, create_dir_all, metadata, remove_file};
use std::io::{BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{Error, anyhow};
use fancy_duration::AsFancyDuration;
use flate2::write::GzDecoder;
use log::error;
use log::info;
use reqwest::blocking::Client;

use crate::files::{ALL_DATA_FILES, Download};

fn download_one(path: impl AsRef<Path>, client: &Client, download: &Download) -> Result<(), Error> {
	let filename = path.as_ref().join(download.filename);

	if let Ok(metadata) = metadata(&filename)
		&& metadata.is_file()
		&& let Ok(modified) = metadata.modified()
		&& let Ok(elapsed) = modified.elapsed()
		&& elapsed < *download.update_frequency / 3
	{
		info!(
			"Skipping {} (last downloaded {} ago)",
			download.url,
			elapsed.fancy_duration().truncate(2)
		);
		return Ok(());
	}

	info!("Downloading {}...", download.url);

	let mut response = client.get(download.url).send()?;

	let temp_filename = path.as_ref().join(format!("{}.new", download.filename));
	let _ = remove_file(&temp_filename);
	let temp_file = tempfile::Builder::new()
		.prefix(&temp_filename)
		.suffix("")
		.rand_bytes(0)
		.permissions(Permissions::from_mode(0o666))
		.tempfile()
		.map_err(|err| anyhow!("{}: open: {err}", temp_filename.display()))?;

	assert!(download.filename.ends_with(".zst"));

	let bytes_written = if download.url.ends_with(".zst") {
		let mut file = BufWriter::new(&temp_file);
		let bytes_written = response
			.copy_to(&mut file)
			.map_err(|err| anyhow!("{}: write: {err}", temp_filename.display()))?;

		file.flush()
			.map_err(|err| anyhow!("{}: flush: {err}", temp_filename.display()))?;

		bytes_written
	} else if download.url.ends_with(".gz") {
		let file = zstd::stream::write::Encoder::new(&temp_file, 9)?.auto_finish();
		let mut file = GzDecoder::new(file);
		let bytes_written = response
			.copy_to(&mut file)
			.map_err(|err| anyhow!("{}: write: {err}", temp_filename.display()))?;

		file.finish()
			.map_err(|err| anyhow!("{}: finish: {err}", temp_filename.display()))?;

		bytes_written
	} else {
		let mut file = zstd::stream::write::Encoder::new(&temp_file, 9)?;
		let bytes_written = response
			.copy_to(&mut file)
			.map_err(|err| anyhow!("{}: write: {err}", temp_filename.display()))?;

		file.finish()
			.map_err(|err| anyhow!("{}: finish: {err}", temp_filename.display()))?;

		bytes_written
	};

	temp_file
		.persist(&filename)
		.map_err(|err| anyhow!("{}: rename: {err}", filename.display()))?;

	info!("Saved {} ({bytes_written} bytes)", download.filename);

	Ok(())
}

pub fn all_files(path: impl AsRef<Path>) -> Result<(), Error> {
	let version = match env!("VERGEN_GIT_DESCRIBE") {
		"" | "VERGEN_IDEMPOTENT_OUTPUT" => clap::crate_version!(),
		_ => env!("VERGEN_GIT_DESCRIBE"),
	}
	.to_owned();
	let user_agent = format!("uk.uuid.{}/{}", env!("CARGO_PKG_NAME"), version);
	let client = Client::builder().user_agent(user_agent).build()?;

	create_dir_all(&path).map_err(|err| anyhow!("{}: mkdir: {err}", path.as_ref().display()))?;

	let (successes, failures) = ALL_DATA_FILES
		.iter()
		.map(Download::from)
		.map(|download| download_one(&path, &client, &download))
		.map(|result| match result {
			Ok(_) => true,
			Err(err) => {
				error!("{err}");
				false
			}
		})
		.fold((0_u32, 0_u32), |acc, e| {
			(acc.0 + e as u32, acc.1 + !e as u32)
		});

	if failures > 0 {
		let total = successes + failures;

		anyhow::bail!("Download failed for {failures}/{total} files");
	}

	Ok(())
}
