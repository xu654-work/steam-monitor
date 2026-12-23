import importlib.util
import struct
import unittest
from pathlib import Path
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location(
    "rp", Path(__file__).parent / ".." / "tools" / "resolve_patterns.py")
rp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rp)

GAB = 0x1000
GAC = 0x3000
SET = 0x5000
KVS = 0x7000
BASE = 0x180000000
VT_HEAD = 0x10000


def literal_bytes(sig: str) -> bytes:
    return bytes(0 if tok is None else tok for tok in rp.signature_tokens(sig))


def make_ctx(gab_count=1, include_vtable=True):
    buf = bytearray(0x20000)
    # Optional header ImageBase needed by p2_set_active_beta.
    struct.pack_into("<I", buf, 0x3C, 0x100)
    struct.pack_into("<Q", buf, 0x100 + 24 + 24, BASE)
    entries = {GAB, GAC, SET, KVS}
    for i in range(gab_count):
        rva = GAB + i * 0x200
        entries.add(rva)
        buf[rva:rva + 64] = literal_bytes(rp.GET_ACTIVE_BETA_SIG)
        # GetActiveBeta calls GetAppConfigValue later in its body (offset
        # 0x40, outside the anchor prologue the signature validates).
        buf[rva + 0x40:rva + 0x45] = b"\xE8" + struct.pack(
            "<i", GAC - (rva + 0x40 + 5))
        buf[GAC:GAC + 32] = literal_bytes(rp.GET_APP_CONFIG_VALUE_SIG)
    buf[SET:SET + 32] = literal_bytes(rp.SET_ACTIVE_BETA_SIG)
    buf[KVS:KVS + 64] = literal_bytes(rp.KEYVALUES_SET_STRING_SIG)

    # vtable slots 24..39; slot36=setter, slot37=getter.
    for slot in range(24, 40):
        rva = SET if slot == 36 else GAB if slot == 37 else 0x200 + slot * 8
        struct.pack_into("<Q", buf, VT_HEAD + slot * 8, BASE + rva)

    img = SimpleNamespace(
        buf=buf,
        secs=[(b".text", 0, len(buf), 0, len(buf))],
        rva2off=lambda r: r if 0 <= r < len(buf) else None,
    )
    runs = []
    if include_vtable:
        funcs = [0x200 + slot * 8 for slot in range(24, 40)]
        funcs[36 - 24] = SET
        funcs[37 - 24] = GAB
        runs = [(VT_HEAD + 24 * 8, funcs)]
    return SimpleNamespace(img=img, _eset=entries,
                           vtable_runs=lambda: runs)


class TestExtraEntries(unittest.TestCase):
    def test_resolves_all_four(self):
        out = rp.p2_extra_entries(make_ctx())
        self.assertEqual(set(out), {
            "GetActiveBeta", "GetAppConfigValue", "SetActiveBeta",
            "KeyValues_SetString"})
        self.assertEqual(out["GetActiveBeta"], (GAB, None))
        self.assertEqual(out["GetAppConfigValue"], (GAC, None))
        self.assertEqual(out["SetActiveBeta"], (SET, None))
        self.assertEqual(out["KeyValues_SetString"], (KVS, None))

    def test_get_active_beta_must_be_unique(self):
        out = rp.p2_extra_entries(make_ctx(gab_count=2))
        rva, err = out["GetActiveBeta"]
        self.assertIsNone(rva)
        self.assertIn("2 GetActiveBeta signature cands", err)
        self.assertIn("GetActiveBeta unresolved", out["SetActiveBeta"][1])

    def test_set_active_beta_needs_valid_vtable_slot(self):
        out = rp.p2_extra_entries(make_ctx(include_vtable=False))
        rva, err = out["SetActiveBeta"]
        self.assertIsNone(rva)
        self.assertIn("0 SetActiveBeta vtable cands", err)

    def test_config_value_call_site_is_verified_by_prologue(self):
        ctx = make_ctx()
        # Point the E8 at a non-matching callee; no other prologue exists.
        ctx.img.buf[GAB + 0x41:GAB + 0x45] = struct.pack("<i", 0x123)
        rva, err = rp.p2_get_app_config_value(ctx, GAB)
        self.assertIsNone(rva)
        self.assertIn("0 GetAppConfigValue call-site cands", err)


if __name__ == "__main__":
    unittest.main()
