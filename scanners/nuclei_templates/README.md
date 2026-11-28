# Selected nuclei templates (S2-05)

The only templates the `nuclei-checks` scanner runs. Copied **unmodified**
(byte for byte, signature line included) from
[projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates):

- Tag: `v10.5.2`
- Commit: `5442582a875f96887bfe403c6de562de460897e7` (2026-11-12)
- Licence: MIT, Copyright (c) 2025 ProjectDiscovery, Inc. — see
  `LICENSE.nuclei-templates.md` in this folder.

Do not edit these files: nuclei is started with `-dut` (signed templates
only), the scanner checks every file's SHA-256 before each run, and
`tests/test_scanner_nuclei.py` fails on any change. To add or update a
template: copy it from a pinned tag, update `TEMPLATES` in
`scanners/nuclei_checks.py` (path, hash), `explanations/findings.yaml` and
the table in `docs/scanners.md`, and send the new list to the mentor before
it is used outside the lab (RoE).

| File | Upstream path | SHA-256 |
| --- | --- | --- |
| `owasp-juice-shop-detected.yaml` | `http/technologies/owasp-juice-shop-detected.yaml` | `b059141176e2400c58afb9eea18df7db74c48d6cadc10dce4edceec6ffcaa3bc` |
| `apache-detect.yaml` | `http/technologies/apache/apache-detect.yaml` | `adda3cf509684a4f9d7b7d27b0e61f99a8023b2ba3b173503be03396037fc62c` |
| `nginx-version.yaml` | `http/technologies/nginx/nginx-version.yaml` | `6f72c3e5f91b9ba32a05c93ed22342497350c1cba656971c5cb6f29bce1df3c9` |
| `wordpress-login.yaml` | `http/exposed-panels/wordpress-login.yaml` | `b3dccba1b0315d8ecacf961efe7f89dd2c0ada596400c5010979542dd4c986a2` |
| `joomla-panel.yaml` | `http/exposed-panels/joomla-panel.yaml` | `09e567dc78cd542c924efa65bc19e6e12a876dfa7f8587f99c820ed7c891b905` |
| `cpanel-login-detect.yaml` | `http/exposed-panels/cpanel-login-detect.yaml` | `7209fa59b7457a5654ff2507bcfeeb7ba99982e7f384f767b8c1abcf79aa9dda` |
| `grafana-detect.yaml` | `http/exposed-panels/grafana-detect.yaml` | `d02c61076e6816676a1a62df6098dabc8acbedb1f0fb3109f7d85e0099281e2d` |
| `jenkins-login.yaml` | `http/exposed-panels/jenkins-login.yaml` | `beabb87b0aeeafbc9f7aedc23be931e189ac6b0e3a0fc3a4915d7c65a8c304f7` |
| `wp-install.yaml` | `http/misconfiguration/installer/wp-install.yaml` | `abc9b6c329bd4fc74c4e69338157570baa79215d03a7f1c9514d71ca07a52aa3` |
| `django-debug-config-enabled.yaml` | `http/misconfiguration/django-debug-config-enabled.yaml` | `733afa201bbe537a934efbea013d9fcf60165e96153280b089d64213207a6214` |
| `laravel-debug-enabled.yaml` | `http/misconfiguration/laravel-debug-enabled.yaml` | `c2d6d6954b8729e432787d33335f986e7db7b8971ff45ee4db4e5db0ec662503` |
| `laravel-debugbar-exposure.yaml` | `http/misconfiguration/laravel-debugbar-exposure.yaml` | `4617a9495856fe4186708816752481d2df37e33ff0ba071df9bc60d728733205` |
| `prometheus-metrics.yaml` | `http/exposures/configs/prometheus-metrics.yaml` | `f2dfdef3aeaa84641c5613067bd7b75669bc488098d51e7475e37983c22954fd` |
