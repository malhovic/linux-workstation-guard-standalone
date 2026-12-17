# Contributing

Read [LICENSE](LICENSE) and [NOTICE](NOTICE) before contributing. Submit only
material you have authority to provide under the project terms. Identify and
attribute any third-party material and retain applicable notices.

Use ordinary issues for reproducible bugs and documentation feedback. Include
the Debian or Ubuntu release, Python version and LWG version, plus a minimal
fixture or redacted output. Follow [SECURITY.md](SECURITY.md) for
suspected vulnerabilities.

For development, run `python3 -m unittest discover -s tests -v` as a normal user.
The public CI workflow builds a wheel from the source distribution and tests it
in an isolated environment. Keep submissions limited to material you have
permission to contribute and identify third-party sources and notices.
