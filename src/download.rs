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

use std::fs::File;
use std::fs::create_dir_all;
use std::fs::rename;
use std::path::Path;

use anyhow::{Error, anyhow};
use log::error;
use log::info;
use reqwest::blocking::Client;

use crate::files::{ALL_DATA_FILES, Download};

fn download_one(path: impl AsRef<Path>, client: &Client, download: &Download) -> Result<(), Error> {
	info!("Downloading {}...", download.url);

	let mut response = client.get(download.url).send()?;
	let filename = path.as_ref().join(format!("{}.new", download.filename));
	let mut file =
		File::create(&filename).map_err(|err| anyhow!("{}: open: {err}", filename.display()))?;
	let bytes_written = response
		.copy_to(&mut file)
		.map_err(|err| anyhow!("{}: write: {err}", filename.display()))?;

	drop(file);

	rename(&filename, path.as_ref().join(download.filename))
		.map_err(|err| anyhow!("{}: rename: {err}", filename.display()))?;
	info!("Saved {} ({bytes_written} bytes)", download.filename);

	Ok(())
}

pub fn all_files(path: impl AsRef<Path>) -> Result<(), Error> {
	let client = Client::builder().build()?;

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
		.fold((0, 0), |acc, e| {
			(acc.0 + if e { 1 } else { 0 }, acc.1 + if e { 0 } else { 1 })
		});

	if failures > 0 {
		let total = successes + failures;

		anyhow::bail!("Download failed for {failures}/{total} files");
	}

	Ok(())
}
