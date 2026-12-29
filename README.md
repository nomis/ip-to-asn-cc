# Overview

Rust application for performing IP to ASN/country lookups using
[RISwhois dumps](https://ris.ripe.net/docs/ris-whois/#riswhois-dumps)
and [RIR allocation and assignment reports](https://www.nro.net/about/rirs/statistics/)

# Usage

Run `ip-to-asn-cc update` to download data and convert it to a sorted database
suitable for binary searching.

Lookup an IP address using `ip-to-asn-cc lookup <ip>` which will return the
country code and ASNs that are advertising this IP address, in most specific
to least specific order, with the most popular advertisements first.
