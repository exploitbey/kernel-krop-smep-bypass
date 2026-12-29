import subprocess
import sys
from pathlib import Path

import pytest

REPO_KOK = Path(__file__).resolve().parents[1]
if str(REPO_KOK) not in sys.path:
    sys.path.insert(0, str(REPO_KOK))

import find_swapgs

TABAN = 0xffffffff81000000
DOSYA_OFFSETI = 0x20
TEXT_UZUNLUK = 0x80
PENCERE = 16
SWAPGS = b"\x0f\x01\xf8"
IRETQ = b"\x48\xcf"


@pytest.fixture
def kucuk_text(monkeypatch):
    monkeypatch.setattr(find_swapgs, "TEXT_BASLANGIC_ADRES", TABAN)
    monkeypatch.setattr(find_swapgs, "TEXT_BITIS_ADRES", TABAN + TEXT_UZUNLUK)
    monkeypatch.setattr(find_swapgs, "TEXT_DOSYA_OFFSET", DOSYA_OFFSETI)
    monkeypatch.setattr(find_swapgs, "MAX_MESAFE", PENCERE)


def raw_yaz(tmp_path, text, onek=None, son=b""):
    if onek is None:
        onek = b"\x90" * DOSYA_OFFSETI
    yol = tmp_path / "vmlinux_raw"
    yol.write_bytes(onek + text + son)
    return str(yol)


def aday_satirlari(cikti):
    return [satir.strip() for satir in cikti.splitlines() if "swapgs @" in satir]


def calistir_ve_hata_al(yol, capsys):
    with pytest.raises(SystemExit) as hata:
        find_swapgs.swapgs_iretq_ara(yol)
    assert hata.value.code == 1
    return capsys.readouterr().out


def test_single_candidate_addresses_are_printed(kucuk_text, tmp_path, capsys):
    text = b"\x90" * 8 + SWAPGS + b"\x90" * 4 + IRETQ + b"\x90" * 8
    yol = raw_yaz(tmp_path, text)

    find_swapgs.swapgs_iretq_ara(yol)

    cikti = capsys.readouterr().out
    assert aday_satirlari(cikti) == [
        f"swapgs @ {TABAN + 8:#x}  |  iretq @ {TABAN + 15:#x}  (aralarinda 7 byte)"
    ]
    assert "1 aday bulundu" in cikti
    assert f"x/10i {TABAN + 8:#x}" in cikti


def test_iretq_right_after_swapgs_reports_relative_offset(kucuk_text, tmp_path, capsys):
    text = b"\x90" * 4 + SWAPGS + IRETQ + b"\x90" * 8
    yol = raw_yaz(tmp_path, text)

    find_swapgs.swapgs_iretq_ara(yol)

    cikti = capsys.readouterr().out
    assert aday_satirlari(cikti) == [
        f"swapgs @ {TABAN + 4:#x}  |  iretq @ {TABAN + 7:#x}  (aralarinda 3 byte)"
    ]


def test_all_candidates_listed_in_ascending_order(kucuk_text, tmp_path, capsys):
    ilk = bytearray(b"\x90" * 0x60)
    ilk[4:7] = SWAPGS
    ilk[9:11] = IRETQ
    ilk[0x30:0x33] = SWAPGS
    ilk[0x39:0x3b] = IRETQ
    yol = raw_yaz(tmp_path, bytes(ilk))

    find_swapgs.swapgs_iretq_ara(yol)

    cikti = capsys.readouterr().out
    assert "2 aday bulundu" in cikti
    assert aday_satirlari(cikti) == [
        f"swapgs @ {TABAN + 4:#x}  |  iretq @ {TABAN + 9:#x}  (aralarinda 5 byte)",
        f"swapgs @ {TABAN + 0x30:#x}  |  iretq @ {TABAN + 0x39:#x}  (aralarinda 9 byte)",
    ]
    assert f"x/10i {TABAN + 4:#x}" in cikti


def test_iretq_before_swapgs_is_not_used(kucuk_text, tmp_path, capsys):
    text = IRETQ + b"\x90" * 6 + SWAPGS + b"\x90" * 10
    yol = raw_yaz(tmp_path, text)

    cikti = calistir_ve_hata_al(yol, capsys)

    assert "Hicbir aday bulunamadi" in cikti


def test_iretq_at_window_edge_is_found(kucuk_text, tmp_path, capsys):
    text = SWAPGS + b"\x90" * 11 + IRETQ
    assert len(text) == PENCERE
    yol = raw_yaz(tmp_path, text)

    find_swapgs.swapgs_iretq_ara(yol)

    cikti = capsys.readouterr().out
    assert aday_satirlari(cikti) == [
        f"swapgs @ {TABAN:#x}  |  iretq @ {TABAN + 14:#x}  (aralarinda 14 byte)"
    ]


def test_iretq_crossing_window_edge_is_ignored(kucuk_text, tmp_path, capsys):
    text = SWAPGS + b"\x90" * 12 + IRETQ + b"\x90" * 8
    yol = raw_yaz(tmp_path, text)

    cikti = calistir_ve_hata_al(yol, capsys)

    assert aday_satirlari(cikti) == []
    assert "Hicbir aday bulunamadi" in cikti


def test_match_in_file_header_is_ignored(kucuk_text, tmp_path, capsys):
    onek = SWAPGS + IRETQ + b"\x3f" * (DOSYA_OFFSETI - len(SWAPGS) - len(IRETQ))
    yol = raw_yaz(tmp_path, b"\x90" * TEXT_UZUNLUK, onek=onek)

    cikti = calistir_ve_hata_al(yol, capsys)

    assert "Hicbir aday bulunamadi" in cikti


def test_scan_stops_at_end_of_text(kucuk_text, tmp_path, capsys):
    text = b"\x90" * (TEXT_UZUNLUK - len(SWAPGS)) + SWAPGS
    yol = raw_yaz(tmp_path, text, son=IRETQ + b"\x90" * 8)

    cikti = calistir_ve_hata_al(yol, capsys)

    assert "Hicbir aday bulunamadi" in cikti


def test_cli_prints_usage_when_file_is_missing():
    sonuc = subprocess.run(
        [sys.executable, str(REPO_KOK / "find_swapgs.py")],
        cwd=REPO_KOK,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    assert sonuc.returncode == 1
    assert "Kullanim" in sonuc.stdout
