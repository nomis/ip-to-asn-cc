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

#[derive(Debug)]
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
	filename: "riswhoisdump.IPv4.gz",
};
const IP6_RISWHOIS_DUMP: DataFile = DataFile::RISwhois {
	url: "https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz",
	filename: "riswhoisdump.IPv6.gz",
};

const DELEGATED_AFRINIC: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
	filename: "delegated-afrinic-extended-latest",
};
const DELEGATED_APNIC: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.apnic.net/pub/apnic/stats/apnic/delegated-apnic-extended-latest",
	filename: "delegated-apnic-extended-latest",
};
const DELEGATED_ARIN: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
	filename: "delegated-arin-extended-latest",
};
const DELEGATED_LACNIC: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
	filename: "delegated-lacnic-extended-latest",
};
const DELEGATED_RIPE: DataFile = DataFile::RIRdelegatedExtended {
	url: "https://ftp.ripe.net/ripe/stats/delegated-ripencc-extended-latest",
	filename: "delegated-ripencc-extended-latest",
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

pub const IP4_DATABASE: &str = "riswhoisdump.IPv4.db";
pub const IP6_DATABASE: &str = "riswhoisdump.IPv6.db";
