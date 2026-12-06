"""Проверка точных RT_ICON / RT_GROUP_ICON собранного Windows EXE без его запуска."""
import ctypes as C
from ctypes import wintypes as W
from pathlib import Path
import struct
import sys


def verify(exe, ico):
    raw = Path(ico).read_bytes()
    reserved, kind, count = struct.unpack_from("<HHH", raw)
    if (reserved, kind, count) != (0, 1, 9):
        raise ValueError("Unexpected ICO header")
    expected = []
    for i in range(count):
        pos = 6 + i*16
        length, offset = struct.unpack_from("<II", raw, pos+8)
        expected.append((raw[pos:pos+12], raw[offset:offset+length]))
    k = C.WinDLL("kernel32", use_last_error=True)
    k.LoadLibraryExW.argtypes = [W.LPCWSTR, W.HANDLE, W.DWORD]
    k.LoadLibraryExW.restype = W.HMODULE
    k.FindResourceW.argtypes = [W.HMODULE, C.c_void_p, C.c_void_p]
    k.FindResourceW.restype = W.HANDLE
    k.SizeofResource.argtypes = [W.HMODULE, W.HANDLE]
    k.SizeofResource.restype = W.DWORD
    k.LoadResource.argtypes = [W.HMODULE, W.HANDLE]
    k.LoadResource.restype = W.HANDLE
    k.LockResource.argtypes = [W.HANDLE]
    k.LockResource.restype = C.c_void_p
    k.FreeLibrary.argtypes = [W.HMODULE]
    k.FreeLibrary.restype = W.BOOL
    callback_type = C.WINFUNCTYPE(W.BOOL, W.HMODULE, C.c_void_p, C.c_void_p, C.c_ssize_t)
    k.EnumResourceNamesW.argtypes = [W.HMODULE, C.c_void_p, callback_type, C.c_ssize_t]
    k.EnumResourceNamesW.restype = W.BOOL
    handle = k.LoadLibraryExW(str(Path(exe).resolve()), None, 0x02 | 0x20)
    if not handle:
        raise C.WinError(C.get_last_error())
    def read_resource(name, typ):
        resource = k.FindResourceW(handle, name, typ)
        if not resource:
            raise C.WinError(C.get_last_error())
        length = k.SizeofResource(handle, resource)
        loaded = k.LoadResource(handle, resource)
        ptr = k.LockResource(loaded) if loaded else None
        if not ptr or not length:
            raise ValueError("Unreadable native icon resource")
        return C.string_at(ptr, length)
    groups = []
    errors = []
    @callback_type
    def collect(module, typ, name, param):
        try:
            group = read_resource(name, 14)
            if len(group) < 6:
                return True
            r,t,n = struct.unpack_from("<HHH", group)
            if r != 0 or t != 1 or len(group) != 6+14*n:
                return True
            values = []
            for i in range(n):
                pos = 6+14*i
                icon_id = struct.unpack_from("<H", group, pos+12)[0]
                values.append((group[pos:pos+12], read_resource(icon_id, 3)))
            groups.append(values)
        except Exception as exc:
            errors.append(str(exc))
        return True
    try:
        if not k.EnumResourceNamesW(handle, 14, collect, 0):
            raise C.WinError(C.get_last_error())
        if not any(sorted(x) == sorted(expected) for x in groups):
            raise ValueError("Native EXE icon does not match the approved ICO: " + "; ".join(errors))
    finally:
        k.FreeLibrary(handle)
    print("Native EXE icon: all 9 exact frames verified")


if __name__ == "__main__":
    verify(sys.argv[1], sys.argv[2])
