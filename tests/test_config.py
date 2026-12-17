# SPDX-License-Identifier: MPL-2.0
import os
from pathlib import Path
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from lwg.core.config import Config, ConfigError, load_config, parse_config, MAX_CONFIG_BYTES
from lwg.core.policy import PolicyMode


class ConfigTests(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(load_config(), Config())
        self.assertEqual(parse_config(b"schema_version=1"), Config())
        self.assertEqual(Config().policy_for("security.boot"), PolicyMode.WARN)

    def test_example(self):
        self.assertEqual(load_config(ROOT / "config/lwg.example.toml"), Config())

    def test_overrides(self):
        config = parse_config(b'''schema_version=1
[general]
profile="gaming"
[runner]
timeout_seconds=300
max_output_bytes=1
[policy]
default="off"
[policy.checks]
"security.boot"="enforce"
''')
        self.assertEqual(config.profile, "gaming")
        self.assertEqual(config.timeout_seconds, 300)
        self.assertEqual(config.max_output_bytes, 1)
        self.assertEqual(config.policy_for("security.boot"), PolicyMode.ENFORCE)
        self.assertEqual(config.policy_for("other"), PolicyMode.OFF)
        config.validate_check_ids({"security.boot"})
        with self.assertRaises(ConfigError):
            config.validate_check_ids({"security.other"})

    def test_immutable(self):
        with self.assertRaises(FrozenInstanceError):
            Config().profile = "server"
        with self.assertRaises(ConfigError):
            Config(check_policies=[])
        with self.assertRaises(ConfigError):
            Config(check_policies=(("x", PolicyMode.OFF), ("x", PolicyMode.WARN)))

    def test_invalid_schema(self):
        for text in (b"", b"schema_version=2", b"schema_version=true", b"schema_version=1.0"):
            with self.subTest(text=text), self.assertRaises(ConfigError):
                parse_config(text)

    def test_invalid_structure(self):
        for text in (b"extra=1", b"general=1", b"runner=[]", b"policy=false",
                     b"[general]\nextra=1", b"[runner]\nextra=1", b"[policy]\nchecks=1",
                     b"[policy]\nextra=1", b"[general]\nprofile='bogus'"):
            with self.subTest(text=text), self.assertRaises(ConfigError):
                parse_config(b"schema_version=1\n" + text)

    def test_invalid_limits(self):
        for setting in ("timeout_seconds=true", "timeout_seconds=0", "timeout_seconds=-1",
                        "timeout_seconds=301", "timeout_seconds=nan", "timeout_seconds=inf",
                        "max_output_bytes=true", "max_output_bytes=1.0", "max_output_bytes=0",
                        "max_output_bytes=16777217"):
            with self.subTest(setting=setting), self.assertRaises(ConfigError):
                parse_config(("schema_version=1\n[runner]\n" + setting).encode())

    def test_invalid_policies(self):
        for text in (b"[policy]\ndefault='WARN'", b"[policy]\ndefault=1",
                     b"[policy.checks]\nsecurity.boot='warn'", b"[policy.checks]\n'Bad'='warn'",
                     b"[policy.checks]\n'x'='bad'"):
            with self.subTest(text=text), self.assertRaises(ConfigError):
                parse_config(b"schema_version=1\n" + text)

    def test_invalid_document(self):
        for data in (b"\xff", b"[", b"schema_version=1\nschema_version=1",
                     b"x=" + b"["*2000 + b"]"*2000, b" "*(MAX_CONFIG_BYTES+1)):
            with self.assertRaises(ConfigError):
                parse_config(data)

    def test_explicit_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "file.toml"
            with self.assertRaises(ConfigError):
                load_config(path)
            path.write_bytes(b"schema_version=1")
            self.assertEqual(load_config(path), Config())
            link = root / "link"
            link.symlink_to(path)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            for invalid in (link, fifo, root):
                with self.assertRaises(ConfigError):
                    load_config(invalid)
            path.write_bytes(b" "*(MAX_CONFIG_BYTES+1))
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_exact_size(self):
        prefix = b"schema_version=1\n#"
        self.assertEqual(parse_config(prefix + b" "*(MAX_CONFIG_BYTES-len(prefix))), Config())
