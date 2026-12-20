"""Download Windows runtime binaries (xray.exe, tun2socks.exe, wintun.dll) into ./bin."""

from __future__ import annotations

import io
import pathlib
import sys
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "bin"

XRAY_VERSION = "v26.3.27"
XRAY_URL = f"https://github.com/XTLS/Xray-core/releases/download/{XRAY_VERSION}/Xray-windows-64.zip"
TUN2SOCKS_URL = "https://github.com/xjasonlyu/tun2socks/releases/latest/download/tun2socks-windows-amd64.zip"
WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"


def download(url: str) -> bytes:
    print(f"Downloading {url} ...", flush=True)
    req = urllib.request.Request(url, headers={"User-Agent": "vpnmir-build/2.2"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def extract_match(zip_bytes: bytes, predicate, dest_name: str) -> pathlib.Path:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for member in zf.namelist():
            if predicate(member.replace("\\", "/")):
                out = BIN_DIR / dest_name
                out.write_bytes(zf.read(member))
                print(f"Extracted -> {out}", flush=True)
                return out
    raise RuntimeError(f"Could not find {dest_name} in archive")


def main() -> int:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    xray_zip = download(XRAY_URL)
    extract_match(xray_zip, lambda p: pathlib.PurePosixPath(p).name.lower() == "xray.exe", "xray.exe")
    for asset in ("geoip.dat", "geosite.dat"):
        try:
            extract_match(xray_zip, lambda p, a=asset: pathlib.PurePosixPath(p).name.lower() == a, asset)
        except RuntimeError:
            print(f"Optional asset {asset} not found in archive", flush=True)
    extract_match(
        download(TUN2SOCKS_URL),
        lambda p: pathlib.PurePosixPath(p).name.lower().startswith("tun2socks") and p.lower().endswith(".exe"),
        "tun2socks.exe",
    )
    extract_match(download(WINTUN_URL), lambda p: p.lower().endswith("amd64/wintun.dll"), "wintun.dll")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
