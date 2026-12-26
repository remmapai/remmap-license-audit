"""Bundled SPDX license metadata, exceptions, aliases, and compatibility rules."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LicenseInfo:
    """Metadata for a known SPDX or well-known license identifier."""

    spdx_id: str
    name: str
    category: str  # permissive, public-domain, weak-copyleft, strong-copyleft, network-copyleft, source-available, proprietary, deprecated
    effective_category: str  # underlying legal category even when deprecated
    osi_approved: bool = False
    fsf_libre: bool = False
    deprecated: bool = False
    replacement: str = ""
    notes: str = ""


def _lic(
    spdx_id: str,
    name: str,
    category: str,
    *,
    effective_category: str | None = None,
    osi: bool = False,
    fsf: bool = False,
    deprecated: bool = False,
    replacement: str = "",
    notes: str = "",
) -> LicenseInfo:
    return LicenseInfo(
        spdx_id=spdx_id,
        name=name,
        category=category,
        effective_category=effective_category or category,
        osi_approved=osi,
        fsf_libre=fsf,
        deprecated=deprecated,
        replacement=replacement,
        notes=notes,
    )


_LICENSE_LIST: tuple[LicenseInfo, ...] = (
    # Permissive
    _lic("MIT", "MIT License", "permissive", osi=True, fsf=True),
    _lic("MIT-0", "MIT No Attribution", "permissive", osi=True),
    _lic("Apache-2.0", "Apache License 2.0", "permissive", osi=True, fsf=True),
    _lic("Apache-1.1", "Apache License 1.1", "permissive", osi=True, fsf=True),
    _lic("BSD-2-Clause", "BSD 2-Clause Simplified License", "permissive", osi=True, fsf=True),
    _lic("BSD-2-Clause-Patent", "BSD-2-Clause Plus Patent License", "permissive", osi=True),
    _lic("BSD-3-Clause", "BSD 3-Clause New or Revised License", "permissive", osi=True, fsf=True),
    _lic("BSD-3-Clause-Clear", "BSD 3-Clause Clear License", "permissive", fsf=True),
    _lic("BSD-4-Clause", "BSD 4-Clause Original or Old License", "permissive", fsf=True, notes="Advertising clause incompatible with GPL"),
    _lic("ISC", "ISC License", "permissive", osi=True, fsf=True),
    _lic("Zlib", "zlib License", "permissive", osi=True, fsf=True),
    _lic("BSL-1.0", "Boost Software License 1.0", "permissive", osi=True, fsf=True),
    _lic("PostgreSQL", "PostgreSQL License", "permissive", osi=True),
    _lic("Python-2.0", "Python License 2.0", "permissive", osi=True, fsf=True),
    _lic("NCSA", "University of Illinois/NCSA Open Source License", "permissive", osi=True, fsf=True),
    _lic("UPL-1.0", "Universal Permissive License v1.0", "permissive", osi=True, fsf=True),
    _lic("BlueOak-1.0.0", "Blue Oak Model License 1.0.0", "permissive", osi=True),
    _lic("Artistic-2.0", "Artistic License 2.0", "permissive", osi=True, fsf=True),
    _lic("X11", "X11 License", "permissive", fsf=True),
    _lic("OpenSSL", "OpenSSL License", "permissive", notes="Advertising clause conflicts with pure GPL without exception"),
    _lic("SSLeay", "Original SSLeay License", "permissive"),
    _lic("curl", "curl License", "permissive"),
    _lic("libpng-2.0", "PNG Reference Library version 2", "permissive"),
    _lic("Libtiff", "libtiff License", "permissive"),
    _lic("FTL", "Freetype Project License", "permissive", fsf=True),
    _lic("Ruby", "Ruby License", "permissive", fsf=True),
    _lic("PHP-3.01", "PHP License v3.01", "permissive", osi=True),
    _lic("HPND", "Historical Permission Notice and Disclaimer", "permissive", osi=True, fsf=True),
    _lic("W3C", "W3C Software Notice and License", "permissive", osi=True, fsf=True),
    _lic("SGI-B-2.0", "SGI Free Software License B v2.0", "permissive", fsf=True),
    _lic("CC-BY-4.0", "Creative Commons Attribution 4.0 International", "permissive"),
    _lic("CC-BY-3.0", "Creative Commons Attribution 3.0 Unported", "permissive"),
    _lic("ICU", "ICU License", "permissive"),
    _lic("JSON", "JSON License", "source-available", notes="Good-not-Evil clause is non-OSI and non-free"),
    # Public Domain
    _lic("0BSD", "BSD Zero Clause License", "public-domain", osi=True),
    _lic("Unlicense", "The Unlicense", "public-domain", osi=True, fsf=True),
    _lic("CC0-1.0", "Creative Commons Zero v1.0 Universal", "public-domain", fsf=True),
    _lic("WTFPL", "Do What The F*ck You Want To Public License", "public-domain", fsf=True),
    # Weak Copyleft
    _lic("LGPL-2.0-only", "GNU Library General Public License v2 only", "weak-copyleft", osi=True, fsf=True),
    _lic("LGPL-2.0-or-later", "GNU Library General Public License v2 or later", "weak-copyleft", osi=True, fsf=True),
    _lic("LGPL-2.1-only", "GNU Lesser General Public License v2.1 only", "weak-copyleft", osi=True, fsf=True),
    _lic("LGPL-2.1-or-later", "GNU Lesser General Public License v2.1 or later", "weak-copyleft", osi=True, fsf=True),
    _lic("LGPL-3.0-only", "GNU Lesser General Public License v3.0 only", "weak-copyleft", osi=True, fsf=True),
    _lic("LGPL-3.0-or-later", "GNU Lesser General Public License v3.0 or later", "weak-copyleft", osi=True, fsf=True),
    _lic("MPL-2.0", "Mozilla Public License 2.0", "weak-copyleft", osi=True, fsf=True),
    _lic("MPL-2.0-no-copyleft-exception", "Mozilla Public License 2.0 (no copyleft exception)", "weak-copyleft", osi=True),
    _lic("MPL-1.1", "Mozilla Public License 1.1", "weak-copyleft", osi=True, fsf=True),
    _lic("EPL-2.0", "Eclipse Public License 2.0", "weak-copyleft", osi=True, fsf=True),
    _lic("EPL-1.0", "Eclipse Public License 1.0", "weak-copyleft", osi=True, fsf=True),
    _lic("CDDL-1.0", "Common Development and Distribution License 1.0", "weak-copyleft", osi=True, fsf=True),
    _lic("CDDL-1.1", "Common Development and Distribution License 1.1", "weak-copyleft", fsf=True),
    _lic("CPL-1.0", "Common Public License 1.0", "weak-copyleft", osi=True),
    _lic("EUPL-1.2", "European Union Public License 1.2", "weak-copyleft", osi=True, fsf=True),
    _lic("OSL-3.0", "Open Software License 3.0", "weak-copyleft", osi=True, fsf=True),
    _lic("MS-PL", "Microsoft Public License", "weak-copyleft", osi=True, fsf=True),
    _lic("MS-RL", "Microsoft Reciprocal License", "weak-copyleft", osi=True),
    # Strong Copyleft
    _lic("GPL-2.0-only", "GNU General Public License v2.0 only", "strong-copyleft", osi=True, fsf=True),
    _lic("GPL-2.0-or-later", "GNU General Public License v2.0 or later", "strong-copyleft", osi=True, fsf=True),
    _lic("GPL-3.0-only", "GNU General Public License v3.0 only", "strong-copyleft", osi=True, fsf=True),
    _lic("GPL-3.0-or-later", "GNU General Public License v3.0 or later", "strong-copyleft", osi=True, fsf=True),
    _lic("CC-BY-SA-4.0", "Creative Commons Attribution Share Alike 4.0 International", "strong-copyleft"),
    _lic("CC-BY-SA-3.0", "Creative Commons Attribution Share Alike 3.0 Unported", "strong-copyleft"),
    _lic("ODbL-1.0", "Open Data Commons Open Database License v1.0", "strong-copyleft"),
    _lic("Sleepycat", "Sleepycat License", "strong-copyleft", osi=True, fsf=True),
    _lic("QPL-1.0", "Q Public License 1.0", "strong-copyleft", osi=True),
    _lic("RPSL-1.0", "RealNetworks Public Source License v1.0", "strong-copyleft", osi=True),
    # Network Copyleft
    _lic("AGPL-3.0-only", "GNU Affero General Public License v3.0 only", "network-copyleft", osi=True, fsf=True),
    _lic("AGPL-3.0-or-later", "GNU Affero General Public License v3.0 or later", "network-copyleft", osi=True, fsf=True),
    _lic("AGPL-1.0-only", "Affero General Public License v1.0 only", "network-copyleft"),
    _lic("AGPL-1.0-or-later", "Affero General Public License v1.0 or later", "network-copyleft"),
    _lic("SSPL-1.0", "Server Side Public License v1", "network-copyleft", notes="Non-OSI network-copyleft / source-available license"),
    # Source-available
    _lic("BUSL-1.1", "Business Source License 1.1", "source-available"),
    _lic("Elastic-2.0", "Elastic License 2.0", "source-available"),
    _lic("Fair", "Fair License", "source-available"),
    _lic("PolyForm-Noncommercial-1.0.0", "PolyForm Noncommercial License 1.0.0", "source-available"),
    _lic("PolyForm-Small-Business-1.0.0", "PolyForm Small Business License 1.0.0", "source-available"),
    _lic("FSL-1.1-MIT", "Functional Source License, Version 1.1, MIT Future License", "source-available"),
    _lic("FSL-1.1-Apache-2.0", "Functional Source License, Version 1.1, Apache 2.0 Future License", "source-available"),
    _lic("CC-BY-NC-4.0", "Creative Commons Attribution Non Commercial 4.0 International", "source-available"),
    _lic("CC-BY-NC-SA-4.0", "Creative Commons Attribution Non Commercial Share Alike 4.0 International", "source-available"),
    # Proprietary
    _lic("Proprietary", "Proprietary License", "proprietary"),
    _lic("UNLICENSED", "Unlicensed / All Rights Reserved", "proprietary"),
    # Deprecated SPDX identifiers (preserve effective_category so policy checks remain accurate)
    _lic("GPL-2.0", "GNU General Public License v2.0 only (deprecated)", "deprecated", effective_category="strong-copyleft", osi=True, fsf=True, deprecated=True, replacement="GPL-2.0-only"),
    _lic("GPL-2.0+", "GNU General Public License v2.0 or later (deprecated)", "deprecated", effective_category="strong-copyleft", osi=True, fsf=True, deprecated=True, replacement="GPL-2.0-or-later"),
    _lic("GPL-3.0", "GNU General Public License v3.0 only (deprecated)", "deprecated", effective_category="strong-copyleft", osi=True, fsf=True, deprecated=True, replacement="GPL-3.0-only"),
    _lic("GPL-3.0+", "GNU General Public License v3.0 or later (deprecated)", "deprecated", effective_category="strong-copyleft", osi=True, fsf=True, deprecated=True, replacement="GPL-3.0-or-later"),
    _lic("LGPL-2.0", "GNU Library General Public License v2 only (deprecated)", "deprecated", effective_category="weak-copyleft", osi=True, fsf=True, deprecated=True, replacement="LGPL-2.0-only"),
    _lic("LGPL-2.0+", "GNU Library General Public License v2 or later (deprecated)", "deprecated", effective_category="weak-copyleft", osi=True, fsf=True, deprecated=True, replacement="LGPL-2.0-or-later"),
    _lic("LGPL-2.1", "GNU Lesser General Public License v2.1 only (deprecated)", "deprecated", effective_category="weak-copyleft", osi=True, fsf=True, deprecated=True, replacement="LGPL-2.1-only"),
    _lic("LGPL-2.1+", "GNU Lesser General Public License v2.1 or later (deprecated)", "deprecated", effective_category="weak-copyleft", osi=True, fsf=True, deprecated=True, replacement="LGPL-2.1-or-later"),
    _lic("LGPL-3.0", "GNU Lesser General Public License v3.0 only (deprecated)", "deprecated", effective_category="weak-copyleft", osi=True, fsf=True, deprecated=True, replacement="LGPL-3.0-only"),
    _lic("LGPL-3.0+", "GNU Lesser General Public License v3.0 or later (deprecated)", "deprecated", effective_category="weak-copyleft", osi=True, fsf=True, deprecated=True, replacement="LGPL-3.0-or-later"),
    _lic("AGPL-3.0", "GNU Affero General Public License v3.0 only (deprecated)", "deprecated", effective_category="network-copyleft", osi=True, fsf=True, deprecated=True, replacement="AGPL-3.0-only"),
    _lic("AGPL-3.0+", "GNU Affero General Public License v3.0 or later (deprecated)", "deprecated", effective_category="network-copyleft", osi=True, fsf=True, deprecated=True, replacement="AGPL-3.0-or-later"),
    _lic("BSD-2-Clause-FreeBSD", "BSD 2-Clause FreeBSD License (deprecated)", "deprecated", effective_category="permissive", deprecated=True, replacement="BSD-2-Clause"),
    _lic("BSD-2-Clause-NetBSD", "BSD 2-Clause NetBSD License (deprecated)", "deprecated", effective_category="permissive", deprecated=True, replacement="BSD-2-Clause"),
    _lic("StandardML-NJ", "Standard ML of New Jersey License (deprecated)", "deprecated", effective_category="permissive", deprecated=True, replacement="SMLNJ"),
    _lic("wxWindows", "wxWindows Library License (deprecated)", "deprecated", effective_category="weak-copyleft", deprecated=True, replacement="LGPL-2.0-or-later WITH WxWindows-exception-3.1"),
    _lic("Nunit", "Nunit License (deprecated)", "deprecated", effective_category="permissive", deprecated=True, replacement="Zlib"),
)

SPDX_LICENSES: dict[str, LicenseInfo] = {info.spdx_id: info for info in _LICENSE_LIST}
SPDX_LICENSES_LOWER: dict[str, LicenseInfo] = {info.spdx_id.lower(): info for info in _LICENSE_LIST}

SPDX_EXCEPTIONS: dict[str, str] = {
    "LLVM-exception": "LLVM Exception",
    "Classpath-exception-2.0": "Classpath exception 2.0",
    "GCC-exception-3.1": "GCC Runtime Library exception 3.1",
    "Autoconf-exception-2.0": "Autoconf exception 2.0",
    "Autoconf-exception-3.0": "Autoconf exception 3.0",
    "Bison-exception-2.2": "Bison exception 2.2",
    "Font-exception-2.0": "Font exception 2.0",
    "Freertos-exception-2.0": "FreeRTOS Exception 2.0",
    "GNU-javamail-exception": "GNU JavaMail exception",
    "Libtool-exception": "Libtool Exception",
    "LZMA-exception": "LZMA exception",
    "OCaml-LGPL-linking-exception": "OCaml LGPL Linking Exception",
    "OpenVPN-openssl-exception": "OpenVPN OpenSSL Exception",
    "Qt-GPL-exception-1.0": "Qt GPL exception 1.0",
    "Qt-LGPL-exception-1.1": "Qt LGPL exception 1.1",
    "SHL-2.0": "Solderpad Hardware License v2.0",
    "Swift-exception": "Swift Exception",
    "Universal-FOSS-exception-1.0": "Universal FOSS Exception, Version 1.0",
    "WxWindows-exception-3.1": "WxWindows Library Exception 3.1",
    "389-exception": "389 Directory Server Exception",
    "DigiRule-FOSS-exception": "DigiRule FOSS License Exception",
    "eCos-exception-2.0": "eCos exception 2.0",
    "FLTK-exception": "FLTK exception",
    "mif-exception": "Macros and Inline Functions Exception",
    "u-boot-exception-2.0": "U-Boot exception 2.0",
    "PS-or-PDF-font-exception-20170817": "PS/PDF font exception (2017-08-17)",
    "Linux-syscall-note": "Linux Syscall Note",
}
SPDX_EXCEPTIONS_LOWER: dict[str, str] = {k.lower(): k for k in SPDX_EXCEPTIONS}

# Common non-SPDX aliases found in manifests/lockfiles -> canonical SPDX ID
LICENSE_ALIASES: dict[str, str] = {
    "mit license": "MIT",
    "the mit license": "MIT",
    "the mit license (mit)": "MIT",
    "apache 2": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0",
    "asl 2.0": "Apache-2.0",
    "asl-2.0": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd license": "BSD-3-Clause",
    "bsd-3": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "bsd-2": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 2-clause license": "BSD-2-Clause",
    "simplified bsd": "BSD-2-Clause",
    "isc license": "ISC",
    "isc license (iscl)": "ISC",
    "public domain": "Unlicense",
    "the unlicense": "Unlicense",
    "psf": "Python-2.0",
    "psf-2.0": "Python-2.0",
    "python software foundation license": "Python-2.0",
    "gplv2": "GPL-2.0-only",
    "gpl v2": "GPL-2.0-only",
    "gplv2+": "GPL-2.0-or-later",
    "gplv3": "GPL-3.0-only",
    "gpl v3": "GPL-3.0-only",
    "gplv3+": "GPL-3.0-or-later",
    "gnu general public license v2": "GPL-2.0-only",
    "gnu general public license v3": "GPL-3.0-only",
    "lgplv2.1": "LGPL-2.1-only",
    "lgplv3": "LGPL-3.0-only",
    "agplv3": "AGPL-3.0-only",
    "agpl-3": "AGPL-3.0-only",
    "mpl 2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "epl 2.0": "EPL-2.0",
    "eclipse public license 2.0": "EPL-2.0",
    "commercial": "Proprietary",
    "proprietary": "Proprietary",
    "all rights reserved": "UNLICENSED",
    "unlicensed": "UNLICENSED",
    "bsl-1.1": "BUSL-1.1",
}

# Known pairwise license incompatibilities: frozenset({a, b}) -> human explanation
INCOMPATIBLE_PAIRS: dict[frozenset[str], str] = {
    frozenset({"GPL-2.0-only", "Apache-2.0"}): (
        "Apache-2.0 patent termination and indemnification terms are incompatible with GPL-2.0-only "
        "(FSF notes Apache-2.0 is compatible with GPL-3.0, not GPL-2.0-only)."
    ),
    frozenset({"GPL-2.0-only", "GPL-3.0-only"}): (
        "GPL-2.0-only and GPL-3.0-only are mutually incompatible unless the GPL-2.0 component is licensed GPL-2.0-or-later."
    ),
    frozenset({"GPL-2.0-only", "GPL-3.0-or-later"}): (
        "GPL-2.0-only cannot be combined with GPL-3.0-or-later in a single derivative work."
    ),
    frozenset({"GPL-2.0-only", "AGPL-3.0-only"}): (
        "GPL-2.0-only is incompatible with AGPL-3.0-only."
    ),
    frozenset({"GPL-2.0-only", "AGPL-3.0-or-later"}): (
        "GPL-2.0-only is incompatible with AGPL-3.0-or-later."
    ),
    frozenset({"CDDL-1.0", "GPL-2.0-only"}): (
        "CDDL-1.0 and GPL-2.0-only are generally considered incompatible when combined into a single work."
    ),
    frozenset({"CDDL-1.0", "GPL-3.0-only"}): (
        "CDDL-1.0 and GPL-3.0-only are incompatible when combined into a single work."
    ),
    frozenset({"CDDL-1.1", "GPL-2.0-only"}): (
        "CDDL-1.1 and GPL-2.0-only are incompatible when combined into a single work."
    ),
    frozenset({"CDDL-1.1", "GPL-3.0-only"}): (
        "CDDL-1.1 and GPL-3.0-only are incompatible when combined into a single work."
    ),
    frozenset({"EPL-1.0", "GPL-2.0-only"}): (
        "EPL-1.0 choice-of-law and copyleft terms are incompatible with GPL-2.0-only."
    ),
    frozenset({"EPL-1.0", "GPL-3.0-only"}): (
        "EPL-1.0 is incompatible with GPL-3.0-only."
    ),
    frozenset({"BSD-4-Clause", "GPL-2.0-only"}): (
        "BSD-4-Clause advertising clause is incompatible with GPL-2.0-only."
    ),
    frozenset({"BSD-4-Clause", "GPL-3.0-only"}): (
        "BSD-4-Clause advertising clause is incompatible with GPL-3.0-only."
    ),
    frozenset({"OpenSSL", "GPL-2.0-only"}): (
        "OpenSSL advertising clause is incompatible with pure GPL-2.0-only without a linking exception."
    ),
    frozenset({"OpenSSL", "GPL-3.0-only"}): (
        "OpenSSL advertising clause is incompatible with pure GPL-3.0-only without a linking exception."
    ),
    frozenset({"GPL-2.0-only", "LGPL-3.0-only"}): (
        "LGPL-3.0-only is incompatible with GPL-2.0-only."
    ),
    frozenset({"GPL-2.0-only", "MPL-2.0-no-copyleft-exception"}): (
        "MPL-2.0-no-copyleft-exception is incompatible with GPL-2.0-only."
    ),
    frozenset({"GPL-3.0-only", "MPL-2.0-no-copyleft-exception"}): (
        "MPL-2.0-no-copyleft-exception is incompatible with GPL-3.0-only."
    ),
}


def lookup_license(spdx_id: str) -> LicenseInfo | None:
    """Lookup an SPDX identifier (case-insensitive) in the bundled table."""
    if not spdx_id:
        return None
    return SPDX_LICENSES.get(spdx_id) or SPDX_LICENSES_LOWER.get(spdx_id.lower())


def canonical_license_id(spdx_id: str) -> str:
    """Return canonical replacement for deprecated IDs when checking compatibility."""
    info = lookup_license(spdx_id)
    if not info:
        return spdx_id
    if info.deprecated and info.replacement and " WITH " not in info.replacement:
        return info.replacement
    return info.spdx_id


def check_pair_incompatibility(lic_a: str, lic_b: str) -> str | None:
    """Return incompatibility explanation if lic_a and lic_b conflict, else None."""
    ca = canonical_license_id(lic_a)
    cb = canonical_license_id(lic_b)
    if ca == cb:
        return None
    return INCOMPATIBLE_PAIRS.get(frozenset({ca, cb}))
