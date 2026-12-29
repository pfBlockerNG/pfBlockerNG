# Licenses of third-party data and code

## GeoNames

- Data: the table of countries `countries.json`, which is built into `pfb-core`
- Source: GeoNames, <https://www.geonames.org/>, its table
  <https://download.geonames.org/export/dump/countryInfo.txt>
- License: Creative Commons Attribution 4.0 International (CC BY 4.0),
  <https://creativecommons.org/licenses/by/4.0/>
- Changes: reduced to the ID, code, name and continent of each country, with the continent's name
  in place of its code; some values differ from those that GeoNames has today

GeoNames provides the data "as is", without warranty or any representation of accuracy, timeliness
or completeness.

## Python

- Code: parts of three modules of Python 3.11's standard library, which are built into `pfb-core`
- Source: <https://github.com/python/cpython/tree/3.11>
- License: PSF License Version 2, in [`LICENSE-Python.txt`](LICENSE-Python.txt)
- Copyright (c) 2001-2023 Python Software Foundation; All Rights Reserved
- `Lib/ipaddress.py`: Copyright 2007 Google Inc. Licensed to PSF under a Contributor Agreement.

Changes: translated to Go and reduced to what `pfb-core` uses:

- `Lib/ipaddress.py`: the parsing of an address, its text, and whether it is private, loopback,
  unspecified or IPv4-mapped; an address is its bytes, not an object
- `Lib/shlex.py`: `split()` of a text in POSIX mode without comments
- `Lib/encodings/punycode.py`: strict decoding, with a cap on its numbers
