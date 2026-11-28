#!/usr/bin/env python3
"""100% Read-Only Nikon ZR USB Type-C WPD/MTP Probe (Windows Native WPD Driver).

STRICTLY READ-ONLY - DO_NOT_FLASH.
Like ArcaneLantern's `check_readonly.cmd`, this script uses Windows' built-in
WPD (Windows Portable Devices) COM API (`PortableDeviceApi.dll`, no Zadig or
driver replacement required!) to:
  1. Enumerate any connected Nikon USB device (`VID_04B0`).
  2. Read its live model name, firmware version (e.g. `C 2.00`), and manufacturer.
  3. Query the WPD MTP extension list of supported PTP operation codes (`0x1000..0x9FFF`)
     and device properties exposed by the camera over USB Type-C.
  4. Never writes a single byte to the camera's RAM, settings, or flash.
"""

from __future__ import annotations

import ctypes as c
import json
import os
import pathlib
import sys
from typing import Any

LAB_ROOT = pathlib.Path(__file__).resolve().parent.parent
WPD_GUID = "{6AC27878-A6FA-4155-BA85-F98F491D4F33}"
COMMON_GUID = "{F0422A9C-5DC8-4440-B5BD-5DF28835658A}"
MTP_GUID = "{4D545058-1A2E-4106-A357-771E0819FC56}"
DEV_PROPS_GUID = "{26D4979A-E643-4626-9E2B-736DC0C92FDC}"


def enumerate_wpd_interfaces() -> list[str]:
    import comtypes
    cfg = c.WinDLL("CfgMgr32.dll")
    guid = comtypes.GUID(WPD_GUID)
    cfg.CM_Get_Device_Interface_List_SizeW.argtypes = [
        c.POINTER(c.c_ulong),
        c.POINTER(comtypes.GUID),
        c.c_wchar_p,
        c.c_ulong,
    ]
    cfg.CM_Get_Device_Interface_ListW.argtypes = [
        c.POINTER(comtypes.GUID),
        c.c_wchar_p,
        c.c_wchar_p,
        c.c_ulong,
        c.c_ulong,
    ]
    size = c.c_ulong()
    if cfg.CM_Get_Device_Interface_List_SizeW(c.byref(size), c.byref(guid), None, 0):
        return []
    buf = c.create_unicode_buffer(size.value)
    if cfg.CM_Get_Device_Interface_ListW(c.byref(guid), None, buf, size.value, 0):
        return []
    return [x for x in buf[:].split("\0") if x]


def probe_nikon_usb_readonly() -> dict[str, Any]:
    if sys.platform != "win32":
        return {"error": "Run this script on Windows PowerShell (uses native Windows WPD COM driver)."}

    try:
        import comtypes
        import comtypes.client
        import comtypes.gen
    except ImportError:
        return {"error": "Install comtypes first: pip install comtypes"}

    all_ifaces = enumerate_wpd_interfaces()
    nikon_ifaces = [x for x in all_ifaces if "vid_04b0" in x.lower()]

    if not nikon_ifaces:
        return {
            "DO_NOT_FLASH": True,
            "read_only": True,
            "connected": False,
            "all_wpd_interfaces_found": all_ifaces,
            "message": "No Nikon USB device (VID_04B0) detected on USB Type-C. Plug in the Nikon ZR via USB-C and switch the power ON.",
        }

    gen_dir = LAB_ROOT / "firmware" / "unpacked" / "comtypes_gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    comtypes.client.gen_dir = str(gen_dir)
    comtypes.gen.__path__ = [str(gen_dir)]
    sys_root = pathlib.Path(os.environ["SystemRoot"]) / "System32"
    comtypes.client.GetModule(str(sys_root / "PortableDeviceApi.dll"))
    comtypes.client.GetModule(str(sys_root / "PortableDeviceTypes.dll"))
    from comtypes.gen import PortableDeviceApiLib as api, PortableDeviceTypesLib as types

    def make_key(pid: int, cat: str):
        k = api._tagpropertykey()
        k.fmtid = comtypes.GUID(cat)
        k.pid = pid
        return k

    dev = comtypes.client.CreateObject(api.PortableDeviceFTM, interface=api.IPortableDevice)
    client_info = comtypes.client.CreateObject(types.PortableDeviceValues, interface=api.IPortableDeviceValues)
    # Open strictly with GENERIC_READ (0x80000000) if desired or default read inquiry
    dev.Open(nikon_ifaces[0], client_info)
    try:
        keys = comtypes.client.CreateObject(
            types.PortableDeviceKeyCollection, interface=api.IPortableDeviceKeyCollection
        )
        k_mfg = make_key(7, DEV_PROPS_GUID)
        k_model = make_key(8, DEV_PROPS_GUID)
        k_ver = make_key(3, DEV_PROPS_GUID)
        k_serial = make_key(9, DEV_PROPS_GUID)
        for k in (k_mfg, k_model, k_ver, k_serial):
            keys.Add(c.byref(k))
        vals = dev.Content().Properties().GetValues("DEVICE", keys)

        def safe_str(k) -> str:
            try:
                return vals.GetStringValue(c.byref(k))
            except Exception:
                return ""

        identity = {
            "manufacturer": safe_str(k_mfg),
            "model": safe_str(k_model),
            "firmware_version": safe_str(k_ver),
            "serial_number_redacted": bool(safe_str(k_serial)),
        }

        # Query supported MTP/PTP opcodes via WPD_COMMAND_MTP_EXT_GET_SUPPORTED_VENDOR_OPCODES (pid=11)
        cmd = comtypes.client.CreateObject(types.PortableDeviceValues, interface=api.IPortableDeviceValues)
        cat_guid = comtypes.GUID(MTP_GUID)
        cmd.SetGuidValue(c.byref(make_key(1001, COMMON_GUID)), c.byref(cat_guid))
        cmd.SetUnsignedIntegerValue(c.byref(make_key(1002, COMMON_GUID)), 11)
        res = dev.SendCommand(0, cmd)

        vendor_opcodes: list[str] = []
        try:
            col = res.GetIPortableDevicePropVariantCollectionValue(c.byref(make_key(1003, MTP_GUID)))
            count = col.GetCount()
            for i in range(count):
                pv = api.tag_inner_PROPVARIANT()
                col.GetAt(i, c.byref(pv))
                # ulVal is at offset 8 in PROPVARIANT union
                op = c.cast(c.byref(pv, 8), c.POINTER(c.c_uint32)).contents.value
                vendor_opcodes.append(f"0x{op:04x}")
        except Exception as exc:
            vendor_opcodes = [f"query_error: {exc}"]

        return {
            "DO_NOT_FLASH": True,
            "read_only": True,
            "connected": True,
            "usb_interface": nikon_ifaces[0],
            "identity": identity,
            "vendor_ptp_opcodes_count": len(vendor_opcodes),
            "vendor_ptp_opcodes": vendor_opcodes,
            "has_fenestra_fxp2_0x95e0": "0x95e0" in vendor_opcodes,
        }
    finally:
        dev.Close()


if __name__ == "__main__":
    print(json.dumps(probe_nikon_usb_readonly(), indent=2))
