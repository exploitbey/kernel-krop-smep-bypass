"""vmlinux_raw .text bolumunde joker byte destekli coklu gadget tarayici."""

import argparse
import re
import sys

TEXT_BASLANGIC_ADRES = 0xffffffff81000000
TEXT_BITIS_ADRES = 0xffffffff82637970
TEXT_DOSYA_OFFSET = 0x1000


def desen_derle(desen):
    temiz = "".join(desen.split()).replace("_", "").replace(",", "")
    if not temiz or len(temiz) % 2 != 0:
        raise ValueError(f"gecersiz desen: {desen!r}")
    sabit = bytearray()
    maske = bytearray()
    for i in range(0, len(temiz), 2):
        parca = temiz[i:i + 2]
        if parca == "??":
            sabit.append(0)
            maske.append(0)
            continue
        try:
            deger = int(parca, 16)
        except ValueError:
            raise ValueError(f"gecersiz desen: {desen!r}") from None
        sabit.append(deger)
        maske.append(0xFF)
    return bytes(sabit), bytes(maske)


def desen_tara(text_veri, sabit, maske):
    parcalar = []
    for bayt, bayt_maskesi in zip(sabit, maske):
        if bayt_maskesi:
            parcalar.append(re.escape(bytes([bayt])))
        else:
            parcalar.append(b".")
    if not parcalar:
        return []
    kalip = re.compile(b"(?=(" + b"".join(parcalar) + b"))", re.DOTALL)
    return [eslesme.start() for eslesme in kalip.finditer(text_veri)]


def text_yukle(dosya_yolu):
    with open(dosya_yolu, "rb") as dosya:
        veri = dosya.read()
    text_uzunluk = TEXT_BITIS_ADRES - TEXT_BASLANGIC_ADRES
    return veri[TEXT_DOSYA_OFFSET:TEXT_DOSYA_OFFSET + text_uzunluk]


def kendini_test_et():
    ornek = bytes.fromhex("905fc3905f5bc3900f01f85f5f5f")
    denemeler = [
        ("5f c3", [1]),
        ("5F_C3", [1]),
        ("5f ?? c3", [4]),
        ("5f ? c3", None),
        ("0f 01 f8", [8]),
        ("c3", [2, 6]),
        ("5f 5f", [11, 12]),
        ("5f 5f 5f", [11]),
        ("90 5f c3 90 5f", [0]),
        ("cc", []),
    ]
    for desen, beklenen in denemeler:
        if beklenen is None:
            try:
                desen_derle(desen)
            except ValueError:
                continue
            print(f"[-] {desen!r} gecersiz sayilmaliydi")
            return 1
        sabit, maske = desen_derle(desen)
        gelen = desen_tara(ornek, sabit, maske)
        if gelen != beklenen:
            print(f"[-] {desen!r}: beklenen {beklenen}, gelen {gelen}")
            return 1
    print(f"[+] self-test tamam: {len(denemeler)} desen denendi")
    return 0


def main(argv=None):
    ayristirici = argparse.ArgumentParser(
        description="vmlinux_raw .text bolumunde joker byte destekli gadget arar.",
        epilog=(
            "ornekler:\n"
            "  python3 gadget_scan.py vmlinux_raw 5fc3 \"5f ?? c3\"\n"
            "  python3 gadget_scan.py vmlinux_raw 0f01f8 --limit 3\n"
            "  python3 gadget_scan.py --self-test"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ayristirici.add_argument("dosya", nargs="?", help="vmlinux_raw dosyasinin yolu")
    ayristirici.add_argument("desenler", nargs="*", help="hex byte desenleri, joker byte icin ??")
    ayristirici.add_argument("--limit", type=int, default=None, help="desen basina en fazla kac adres yazilsin")
    ayristirici.add_argument("--self-test", action="store_true", help="gomulu orneklerle taramayi dogrula")
    args = ayristirici.parse_args(argv)

    if args.self_test:
        return kendini_test_et()
    if not args.dosya or not args.desenler:
        ayristirici.error("vmlinux_raw yolu ve en az bir desen gerekli")
    if args.limit is not None and args.limit < 1:
        ayristirici.error("--limit en az 1 olmali")

    try:
        derlenmis = [(desen, *desen_derle(desen)) for desen in args.desenler]
    except ValueError as hata:
        ayristirici.error(str(hata))

    try:
        text_veri = text_yukle(args.dosya)
    except OSError as hata:
        print(f"{ayristirici.prog}: {hata}", file=sys.stderr)
        return 1

    for desen, sabit, maske in derlenmis:
        adresler = [TEXT_BASLANGIC_ADRES + ofset for ofset in desen_tara(text_veri, sabit, maske)]
        print(f"[*] {desen.strip().upper()} -> {len(adresler)} eslesme")
        gosterilecek = adresler if args.limit is None else adresler[:args.limit]
        for adres in gosterilecek:
            print(f"  [+] {adres:#x}")
        if adresler:
            print(f"  [!] GDB ile dogrula: x/5i {adresler[0]:#x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
