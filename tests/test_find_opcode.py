import subprocess
import sys
from pathlib import Path

import pytest

REPO_KOK = Path(__file__).resolve().parents[1]
if str(REPO_KOK) not in sys.path:
    sys.path.insert(0, str(REPO_KOK))

import find_opcode

TABAN = 0xffffffff81000000
DOSYA_OFFSETI = 0x20
TEXT_UZUNLUK = 0x80


@pytest.fixture
def kucuk_text(monkeypatch):
    monkeypatch.setattr(find_opcode, "TEXT_BASLANGIC_ADRES", TABAN)
    monkeypatch.setattr(find_opcode, "TEXT_BITIS_ADRES", TABAN + TEXT_UZUNLUK)
    monkeypatch.setattr(find_opcode, "TEXT_DOSYA_OFFSET", DOSYA_OFFSETI)


def raw_yaz(tmp_path, text, onek=None, son=b""):
    if onek is None:
        onek = b"\x90" * DOSYA_OFFSETI
    yol = tmp_path / "vmlinux_raw"
    yol.write_bytes(onek + text + son)
    return str(yol)


def bulunan_satirlar(cikti):
    return [satir.strip() for satir in cikti.splitlines() if "Gadget bulundu" in satir]


def test_single_gadget_address_is_reported(kucuk_text, tmp_path, capsys):
    yol = raw_yaz(tmp_path, b"\x90" * 0x10 + b"\x5f\xc3" + b"\x90" * 0x10)

    find_opcode.opcode_ara(yol, "5FC3")

    cikti = capsys.readouterr().out
    assert bulunan_satirlar(cikti) == [f"[+] Gadget bulundu: {TABAN + 0x10:#x}"]
    assert "Toplam 1 adet" in cikti
    assert "GDB ile dogrulayin: x/3i <adres>" in cikti


def test_multiple_matches_in_ascending_order(kucuk_text, tmp_path, capsys):
    text = b"\x5f\xc3" + b"\x90" * 6 + b"\x5f\xc3" + b"\x90" * 4 + b"\x5f\xc3"
    yol = raw_yaz(tmp_path, text)

    find_opcode.opcode_ara(yol, "5fc3")

    cikti = capsys.readouterr().out
    beklenen = [
        f"[+] Gadget bulundu: {TABAN + 0:#x}",
        f"[+] Gadget bulundu: {TABAN + 8:#x}",
        f"[+] Gadget bulundu: {TABAN + 14:#x}",
    ]
    assert bulunan_satirlar(cikti) == beklenen
    assert "Toplam 3 adet" in cikti


def test_overlapping_hits_are_not_double_counted(kucuk_text, tmp_path, capsys):
    yol = raw_yaz(tmp_path, b"\x5f\x5f\x5f")

    find_opcode.opcode_ara(yol, "5f5f")

    cikti = capsys.readouterr().out
    assert bulunan_satirlar(cikti) == [f"[+] Gadget bulundu: {TABAN:#x}"]
    assert "Toplam 1 adet" in cikti


def test_match_in_file_header_is_ignored(kucuk_text, tmp_path, capsys):
    onek = b"\x5f\xc3" + b"\x3f" * (DOSYA_OFFSETI - 2)
    yol = raw_yaz(tmp_path, b"\x90" * TEXT_UZUNLUK, onek=onek)

    find_opcode.opcode_ara(yol, "5fc3")

    cikti = capsys.readouterr().out
    assert bulunan_satirlar(cikti) == []
    assert "Toplam 0 adet" in cikti


def test_scan_stops_at_end_of_text(kucuk_text, tmp_path, capsys):
    text = b"\x90" * (TEXT_UZUNLUK - 2) + b"\x5f\xc3"
    yol = raw_yaz(tmp_path, text, son=b"\x5f\xc3\x5f\xc3")

    find_opcode.opcode_ara(yol, "5fc3")

    cikti = capsys.readouterr().out
    beklenen_adres = TABAN + TEXT_UZUNLUK - 2
    assert bulunan_satirlar(cikti) == [f"[+] Gadget bulundu: {beklenen_adres:#x}"]
    assert "Toplam 1 adet" in cikti


def test_zero_matches_has_no_gdb_hint(kucuk_text, tmp_path, capsys):
    yol = raw_yaz(tmp_path, b"\x90" * TEXT_UZUNLUK)

    find_opcode.opcode_ara(yol, "5fc3")

    cikti = capsys.readouterr().out
    assert "Toplam 0 adet" in cikti
    assert "GDB" not in cikti


@pytest.mark.parametrize("argumanlar", [[], ["vmlinux_raw"]])
def test_cli_prints_usage_when_args_are_missing(argumanlar):
    sonuc = subprocess.run(
        [sys.executable, str(REPO_KOK / "find_opcode.py"), *argumanlar],
        cwd=REPO_KOK,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    assert sonuc.returncode == 1
    assert "Kullanim" in sonuc.stdout
