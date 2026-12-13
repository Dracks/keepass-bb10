# Third-party licences

KeePass Berry itself is distributed under the MIT licence (see `LICENSE.txt`).

The application also contains code from the following third-party projects.
Because one of them is GPL-3.0, the **combined distributed binary is
GPL-3.0**.

| Component | Upstream | Commit | Licence | Licence text |
| --- | --- | --- | --- | --- |
| FlipPass KDBX engine | https://github.com/Arckanos/FlipPass | `773d61e6a6be1e27724418bf0906e8a6aadb0793` | GPL-3.0-only | `src/db/kdbx/LICENSE-FlipPass-GPL-3.0.txt` |
| Argon2 reference implementation | https://github.com/P-H-C/phc-winner-argon2 | `f57e61e19229e23c4445b85494dbf7c07de721cb` | CC0-1.0 OR Apache-2.0 | `src/db/kdbx/LICENSE-Argon2.txt` |

See `src/db/kdbx/README.md` for the exact vendored file list and the local
patches applied to the vendored code.
