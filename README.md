# Overview

Rust application for performing IP to ASN/country lookups using
[RISwhois dumps](https://ris.ripe.net/docs/ris-whois/#riswhois-dumps)
and [RIR allocation and assignment reports](https://www.nro.net/about/rirs/statistics/)

# Usage

Run `ip-to-asn-cc update` to download data and convert it to a sorted database
suitable for fast binary searching.

```
2027-01-01T15:41:56.391+00:00 - INFO Downloading https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz...
2027-01-01T15:42:00.447+00:00 - INFO Saved riswhoisdump.IPv4.zst (5658312 bytes)
2027-01-01T15:42:00.448+00:00 - INFO Downloading https://www.ris.ripe.net/dumps/riswhoisdump.IPv6.gz...
2027-01-01T15:42:01.424+00:00 - INFO Saved riswhoisdump.IPv6.zst (1358961 bytes)
2027-01-01T15:42:01.424+00:00 - INFO Downloading https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats...
2027-01-01T15:42:06.308+00:00 - INFO Saved delegated-nro-extended-latest.zst (57449471 bytes)
```

Lookup an IP address using `ip-to-asn-cc lookup <ip>` which will return the
country code and unique ASNs that are advertising this IP address, in most
specific to least specific order, with the most popular advertisements first.

## Example (72.249.184.0)

```
inetnum: 72.249.128.0/18
country: US

route:   72.249.184.0/24
origin:  AS394094
peers:   317

route:   72.249.128.0/18
origin:  AS17378
peers:   323
```

## Example (2c0f:59c0:4000::)

```
inet6num: 2c0f:59c0::/32
country:  UG

route6:   2c0f:59c0:4000::/48
origin:   AS29032
peers:    324

route6:   2c0f:59c0::/32
origin:   AS36901
peers:    59
```
