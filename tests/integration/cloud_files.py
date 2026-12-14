# SPDX-License-Identifier: Apache-2.0
"""Creates cloud placeholders with the Windows Cloud Files API (cldapi.dll), for test_cli.py."""

import ctypes
from ctypes import wintypes


class Registration(ctypes.Structure):  # CF_SYNC_REGISTRATION
    _fields_ = [
        ("StructSize", wintypes.ULONG),
        ("ProviderName", wintypes.LPCWSTR),
        ("ProviderVersion", wintypes.LPCWSTR),
        ("SyncRootIdentity", ctypes.c_void_p),
        ("SyncRootIdentityLength", wintypes.DWORD),
        ("FileIdentity", ctypes.c_void_p),
        ("FileIdentityLength", wintypes.DWORD),
        ("ProviderId", ctypes.c_byte * 16),
    ]


class Policies(ctypes.Structure):  # CF_SYNC_POLICIES
    _fields_ = [
        ("StructSize", wintypes.ULONG),
        ("HydrationPrimary", wintypes.USHORT),
        ("HydrationModifier", wintypes.USHORT),
        ("PopulationPrimary", wintypes.USHORT),
        ("PopulationModifier", wintypes.USHORT),
        ("InSync", wintypes.DWORD),
        ("HardLink", wintypes.DWORD),
        ("PlaceholderManagement", wintypes.DWORD),
    ]


class CreateInfo(ctypes.Structure):  # CF_PLACEHOLDER_CREATE_INFO
    _fields_ = [
        ("RelativeFileName", wintypes.LPCWSTR),
        ("CreationTime", ctypes.c_int64),
        ("LastAccessTime", ctypes.c_int64),
        ("LastWriteTime", ctypes.c_int64),
        ("ChangeTime", ctypes.c_int64),
        ("FileAttributes", wintypes.DWORD),
        ("FileSize", ctypes.c_int64),
        ("FileIdentity", ctypes.c_char_p),
        ("FileIdentityLength", wintypes.DWORD),
        ("Flags", wintypes.DWORD),
        ("Result", ctypes.c_long),
        ("CreateUsn", ctypes.c_int64),
    ]


FULL_HYDRATION = 2  # CF_HYDRATION_POLICY_FULL
ALWAYS_FULL_POPULATION = 3  # CF_POPULATION_POLICY_ALWAYS_FULL: listings need no provider
MARK_IN_SYNC = 2  # CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC
SOME_TIME = 133_500_000_000_000_000  # in 2024, as a FILETIME


def _check(function, result):
    if result < 0:
        raise OSError(f"{function} failed with HRESULT 0x{result & 0xFFFFFFFF:08X}")


def register(root):
    registration = Registration(
        StructSize=ctypes.sizeof(Registration), ProviderName="fim-test", ProviderVersion="1"
    )
    policies = Policies(
        StructSize=ctypes.sizeof(Policies),
        HydrationPrimary=FULL_HYDRATION,
        PopulationPrimary=ALWAYS_FULL_POPULATION,
    )
    api = ctypes.WinDLL("cldapi")
    result = api.CfRegisterSyncRoot(
        ctypes.c_wchar_p(root), ctypes.byref(registration), ctypes.byref(policies), 0
    )
    _check("CfRegisterSyncRoot", result)


def create_placeholder(root, name, size):
    info = CreateInfo(
        RelativeFileName=name,
        CreationTime=SOME_TIME,
        LastAccessTime=SOME_TIME,
        LastWriteTime=SOME_TIME,
        ChangeTime=SOME_TIME,
        FileAttributes=0x80,  # FILE_ATTRIBUTE_NORMAL
        FileSize=size,
        FileIdentity=b"id",
        FileIdentityLength=2,
        Flags=MARK_IN_SYNC,
    )
    api = ctypes.WinDLL("cldapi")
    result = api.CfCreatePlaceholders(ctypes.c_wchar_p(root), ctypes.byref(info), 1, 0, None)
    _check("CfCreatePlaceholders", result)
    _check("CfCreatePlaceholders entry", info.Result)


def unregister(root):
    """Best effort: registration may have failed."""
    try:
        ctypes.WinDLL("cldapi").CfUnregisterSyncRoot(ctypes.c_wchar_p(root))
    except OSError:
        pass
