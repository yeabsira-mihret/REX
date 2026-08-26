# Third-Party Notices

This file contains attributions and licensing information for third-party
software used by REX (Reverse Engineering Explorer).

REX itself is licensed under the **Apache License, Version 2.0**
(see the [`LICENSE`](LICENSE) file, © 2026 Yeabsira Mihret).

REX **statically or dynamically links** the components below at build time.
Their respective licenses govern those components; they do not alter the
licensing of REX's own source code. When you redistribute REX binaries,
retain this file together with the REX `LICENSE`.

---

## OpenSSL (libcrypto)

- **Used for:** SHA-256 hashing (`src/hash.c`)
- **Linked:** required for all builds (`-lcrypto`); development package `libssl-dev`
- **License:**
  - OpenSSL **3.0 and later**: **Apache License, Version 2.0**
  - Releases **before 3.0** (1.1.1, 1.1.0, 1.0.2 and earlier): dual **OpenSSL License** and **SSLeay License**
- **Upstream:** <https://www.openssl.org>
- **License text:** distributed with every OpenSSL release in its top-level
  `LICENSE` file, also available at
  <https://www.openssl.org/source/license.html>

> Note: if your build links against an OpenSSL release older than 3.0, the
> OpenSSL/SSLeay license applies to that library, including its request that
> the product include the sentences *"This product includes software developed
> by the OpenSSL Project for use in the OpenSSL Toolkit"* and *"This product
> includes cryptographic software written by Eric Young (eay@cryptsoft.com)"*.
> Users producing redistributable binaries from such builds should add these
> statements to their distribution's documentation.

---

## YARA (VirusTotal)

- **Used for:** rule-based scanning of analyzed samples
  (`--yara`, `src/yara_scan.c`; enabled with `make YARA=1`)
- **Linked:** **optional** — only in `WITH_YARA` builds (`-lyara`,
  development package `libyara-dev`). Default builds and the Python layer's
  external `yara` CLI usage are unaffected.
- **License:** **BSD 3-Clause**
  `Copyright (c) 2007-2016. The YARA Authors. All Rights Reserved.`
- **Upstream:** <https://github.com/VirusTotal/yara>
- **License text:** <https://github.com/VirusTotal/yara/blob/master/COPYING>
  (requires retention of its copyright notice in redistributions — satisfied
  by including this file)

---

## Capstone Engine

- **Used for:** entry-region x86-64 disassembly rendering
  (`src/disasm.c`; enabled with `make CAPSTONE=1`)
- **Linked:** **optional** — only in `WITH_CAPSTONE` builds (`-lcapstone`,
  development package `libcapstone-dev`). Default builds are unaffected.
- **License:** **BSD 3-Clause**
  `Copyright (c) 2013, COSEINC. Designed & implemented by Nguyen Anh Quynh.`
- **Upstream:** <https://www.capstone-engine.org>
- **License text:**
  <https://github.com/capstone-engine/capstone/blob/master/LICENSE.TXT>
  (requires retention of its copyright notice in redistributions — satisfied
  by including this file)

---

## Optional runtime utilities (not distributed with REX)

The following are executed or imported only if present in the user's
environment; REX does not bundle or redistribute them:

- Python standard library / Tkinter — covered by the **Python Software
  Foundation License Version 2** (<https://docs.python.org/3/license.html>)
- `yara-python` package and/or the `yara` command-line tool — governed by
  their own distributions (YARA project, see above)

---

### Trademarks

Any product names mentioned above are trademarks of their respective owners
and are used here solely for identification purposes. This file does not
modify the Apache License 2.0 applying to REX nor any third-party license.
