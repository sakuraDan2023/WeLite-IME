"""Regression checks for the native V panel and the post-input '=' trigger."""
from pathlib import Path
import struct
import unittest

import pefile
from desktop_payload import APP, STAGE, digest
import typing_menu as menu

try:
    import unicorn as uc
    from unicorn import x86_const as reg
except ImportError:
    uc = None


def original(name):
    if name in (menu.TIP32, menu.TIP64):
        return APP / name
    return STAGE / 'Trimmed' / Path(name).name


def built(name):
    return STAGE / 'Menu' / name


class MenuBuild(unittest.TestCase):
    def test_pins_and_limits(self):
        self.assertEqual(menu.ITEMS, (0, 2, 5, 8))
        self.assertEqual(menu.BASE.keys(), menu.RESULT.keys())
        for name in menu.BASE:
            with self.assertRaises(ValueError):
                menu.customize(name, b'wrong input')
            seen = set()
            for at, before, after in menu.changes(name):
                self.assertTrue(0 < len(after) <= len(before))
                span = range(at, at + len(before))
                self.assertTrue(seen.isdisjoint(span))
                seen.update(span)

    @unittest.skipUnless((STAGE / 'Menu').is_dir(), 'requires desktop build')
    def test_payload(self):
        for name in menu.BASE:
            self.assertEqual(digest(original(name)), menu.BASE[name])
            self.assertEqual(digest(built(name)), menu.RESULT[name])
            data = original(name).read_bytes()
            self.assertEqual(menu.customize(name, data), built(name).read_bytes())
            with self.assertRaises(ValueError):
                menu.customize(name, built(name).read_bytes())

    @unittest.skipUnless((STAGE / 'Menu').is_dir(), 'requires desktop build')
    def test_host_keeps_settings_and_phrases(self):
        def modes(path):
            with pefile.PE(str(path), fast_load=True) as image:
                return struct.unpack('<7I', image.get_data(0x885c10, 28))
        old = modes(original(menu.HOST))
        new = modes(built(menu.HOST))
        for mode, target in enumerate(new, 1):
            self.assertEqual(target, 0x885bda if mode in (3, 5, 6) else old[mode-1])


# Only execute short, bounded instruction sequences in synthetic memory.
# No Windows calls, user text, running processes or keyboard state involved.
STACK, OBJ = 0x2001000, 0x2002000


def emulated(path):
    bits = 32 if path == original(menu.TIP32) or path == built(menu.TIP32) else 64
    cpu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32 if bits == 32 else uc.UC_MODE_64)
    with pefile.PE(str(path), fast_load=True) as image:
        cpu.mem_map(0, image.OPTIONAL_HEADER.SizeOfImage)
        cpu.mem_write(0, image.get_memory_mapped_image())
    cpu.mem_map(STACK - 4096, 16384)
    cpu.reg_write(reg.UC_X86_REG_ESP, STACK)
    return cpu


@unittest.skipUnless(uc and (STAGE / 'Menu').is_dir(), 'requires desktop build and Unicorn')
class MenuCode(unittest.TestCase):
    def test_legacy_equal_panel_hidden_and_click_ignored(self):
        cpu = emulated(built(menu.RENDERER))
        # Replay every mode at the native candidate filter, including
        # ordinary, expanded, suggestion, equal-pattern and bubble modes.
        for mode in range(16):
            cpu.reg_write(reg.UC_X86_REG_EBX, mode)
            end = 0xd7b20 if mode in (0, 1, 8, 11, 14) else 0xd7e2e
            cpu.emu_start(0xd7b09, end, count=8)
            self.assertEqual(cpu.reg_read(reg.UC_X86_REG_RIP), end)
        cpu.reg_write(reg.UC_X86_REG_EAX, 12)
        cpu.emu_start(0xd509d, 0xd6657, count=4)
        self.assertEqual(cpu.reg_read(reg.UC_X86_REG_RIP), 0xd6657)

    def test_ai_shortcut_and_delayed_notification(self):
        for name, mask, row, gate, action, callback in [
            (menu.TIP64, 0x392e88, 32, (0x13d316, 0x13d335),
             (0xd541c, 0xd549d), (0x10f1c8, 0x10f4f8)),
            (menu.TIP32, 0x3207f0, 20, (0x10f5de, 0x10f5f7),
             (0xba9b4, 0xbaa28), (0xecc08, 0xece48)),
        ]:
            cpu = emulated(built(name))
            self.assertEqual(cpu.mem_read(mask-row, 8), struct.pack('<II', ord('I'), 3))
            self.assertEqual(cpu.mem_read(mask, 8), bytes(8))
            ip = reg.UC_X86_REG_RIP if name == menu.TIP64 else reg.UC_X86_REG_EIP
            for entry, cleanup in (gate, action, callback):
                for flags in (2, 0x42):
                    cpu.reg_write(reg.UC_X86_REG_EFLAGS, flags)
                    cpu.emu_start(entry, 0, count=1)
                    self.assertEqual(cpu.reg_read(ip), cleanup)

    def test_ai_job_skips_queue_but_keeps_stack_check(self):
        cpu = emulated(built(menu.SERVER))
        cpu.reg_write(reg.UC_X86_REG_RCX, 0)
        cpu.emu_start(0x1aa980, 0x1aaa20, count=12)
        self.assertEqual(cpu.reg_read(reg.UC_X86_REG_RIP), 0x1aaa20)
        self.assertEqual(cpu.mem_read(0x6f3a00, 8),
                         struct.pack('<Q', cpu.reg_read(reg.UC_X86_REG_RCX)))

    def test_equal_uses_same_cancel_arm_as_regular_key(self):
        for name, sites in [
            (menu.TIP64, [(0xd115b, 0xd1165, 0xd12c3), (0xd3dbf, 0xd3dc9, 0xd3f06)]),
            (menu.TIP32, [(0xb6d4f, 0xb6d59, 0xb6e19), (0xb9352, 0xb935b, 0xb92b2)]),
        ]:
            for current in (False, True):
                cpu = emulated(built(name) if current else original(name))
                for start, trigger, cancel in sites:
                    for key in (ord('='), ord('A')):
                        if name == menu.TIP64:
                            cpu.reg_write(reg.UC_X86_REG_R13D, key)
                        else:
                            cpu.reg_write(reg.UC_X86_REG_EAX, key)
                            cpu.reg_write(reg.UC_X86_REG_EBP, OBJ)
                            cpu.mem_write(OBJ - 0x78, struct.pack('<I', key))
                        cpu.emu_start(start, 0, count=2)
                        ip = reg.UC_X86_REG_RIP if name == menu.TIP64 else reg.UC_X86_REG_EIP
                        expected = trigger if not current and key == ord('=') else cancel
                        self.assertEqual(cpu.reg_read(ip), expected)

    def test_v_shortcuts_and_arrows(self):
        cpu = emulated(built(menu.RENDERER))
        for flag in (0, 1):
            cpu.mem_write(OBJ + 0x366, bytes([flag]))
            for index in range(9):
                cpu.reg_write(reg.UC_X86_REG_RCX, OBJ)
                cpu.reg_write(reg.UC_X86_REG_EDX, index)
                cpu.reg_write(reg.UC_X86_REG_RSP, STACK)
                cpu.mem_write(STACK, struct.pack('<Q', 0x1000))
                cpu.emu_start(0x1144d0, 0x1000, count=128)
                self.assertEqual(cpu.reg_read(reg.UC_X86_REG_RIP), 0x1000)
                expected = menu.ITEMS[index] if index < 4 else 0xffffffff
                self.assertEqual(cpu.reg_read(reg.UC_X86_REG_EAX), expected)
            for index, item in enumerate(menu.ITEMS):
                for vk, delta in [(37, -1), (38, -2), (39, 1), (40, 2)]:
                    cpu.mem_write(OBJ + 0x370, struct.pack('<I', item))
                    cpu.reg_write(reg.UC_X86_REG_RCX, OBJ)
                    cpu.reg_write(reg.UC_X86_REG_RBX, OBJ)
                    cpu.reg_write(reg.UC_X86_REG_EDX, vk)
                    cpu.reg_write(reg.UC_X86_REG_ESI, vk)
                    cpu.emu_start(0x10dfb8, 0x10e097, count=192)
                    self.assertEqual(cpu.reg_read(reg.UC_X86_REG_RIP), 0x10e097)
                    result, = struct.unpack('<I', cpu.mem_read(OBJ + 0x370, 4))
                    self.assertEqual(result, menu.ITEMS[max(0, min(3, index + delta))])

    def test_hidden_actions_are_rejected(self):
        cpu = emulated(built(menu.RENDERER))
        for item in range(9):
            for start, arg, allow, reject in [
                (0x10c427, reg.UC_X86_REG_EDI, 0x10c439, 0x10c468),
                (0x113dbf, reg.UC_X86_REG_EBX, 0x113dda, 0x114461),
            ]:
                cpu.reg_write(arg, item)
                end = allow if item in menu.ITEMS else reject
                cpu.emu_start(start, end, count=16)
                self.assertEqual(cpu.reg_read(reg.UC_X86_REG_RIP), end)
            cpu.reg_write(reg.UC_X86_REG_R8, OBJ)
            cpu.reg_write(reg.UC_X86_REG_ESI, 0)
            cpu.reg_write(reg.UC_X86_REG_EAX, item)
            cpu.mem_write(OBJ, struct.pack('<I', item))
            cpu.emu_start(0x111ba0, 0x111bb2, count=16)
            value, = struct.unpack('<I', cpu.mem_read(OBJ, 4))
            self.assertEqual(value, item if item in menu.ITEMS else 0)
