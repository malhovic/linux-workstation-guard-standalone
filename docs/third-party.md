# Third-party software and interfaces

LWG uses the Python standard library and declares zero Python runtime package
dependencies. The wheel and source distribution contain LWG code and project
material. They include no copies of Linux utilities, firmware, drivers, or
third-party build and CI tools.

| External item | Role and source |
| --- | --- |
| Linux kernel sysfs and PCI/DRM | Read-only observation interfaces. [Linux power supply class](https://docs.kernel.org/power/power_supply_class.html) |
| APT, dpkg, systemd, kmod and GNU GRUB | Optional native programs or data sources supplied by the host. [GNU GRUB manual](https://www.gnu.org/software/grub/manual/grub/grub.html) |
| setuptools 84.2.1 and pip | External build and installation tools. Setuptools is hash-pinned and stays in the build environment with its upstream notices. [Setuptools project](https://pypi.org/project/setuptools/84.2.1/) · [pip project](https://pip.pypa.io/) |
| GitHub Actions checkout and setup-python | External MIT-licensed CI actions referenced by pinned commits. [checkout license](https://github.com/actions/checkout/blob/3d3c42e5aac5ba805825da76410c181273ba90b1/LICENSE) · [setup-python license](https://github.com/actions/setup-python/blob/ece7cb06caefa5fff74198d8649806c4678c61a1/LICENSE) |

The GNU GRUB generated header defines the functional command and variable
patterns recognized by the read-only LWG parser. The published source excludes
the saved-selection fixture that reproduces part of that header and the test
cases that depend on it. The other bootloader and lifecycle tests remain in the
standalone suite. No GNU GRUB script or generated header is
distributed as a fixture. The referenced upstream helper credits the Free
Software Foundation, Inc. and is distributed under GPL-3.0-or-later.
[GNU GRUB upstream helper in Debian Sources](https://sources.debian.org/src/grub2/2.16-1/util/grub.d/00_header.in)
