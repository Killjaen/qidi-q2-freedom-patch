"""Створити окрему локальну копію QIDI Q2 01.01.03.02 із трьома змінами OTA."""
import argparse
import hashlib
import os
from pathlib import Path
import struct

STOCK = "c222bb9c77df6fe714e974f915834841be96c291bb75d44cd6f4d371e174f423"
CANDIDATE = "61e1b11f5906256256ac563d423b1086b23e90be76e021f906011872599401ff"
NOP = bytes.fromhex("1f2003d5")
# Файловий зсув, початковий BL, віртуальна адреса його цілі на цьому Q2.
SITES = ((0x12AA88, bytes.fromhex("e26d0594"), 0x686210),
         (0x24E50C, bytes.fromhex("11d1ff97"), 0x642950),
         (0x254714, bytes.fromhex("8fb8ff97"), 0x642950))

def verify_layout(data):
    if len(data) != 91597520 or data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH",data,16)!=(2,183):
        raise ValueError("Невідома структура ELF Q2")
    phoff = struct.unpack_from("<Q",data,32)[0]
    phsize, count = struct.unpack_from("<HH",data,54)
    for offset, original, target in SITES:
        matching = []
        for index in range(count):
            kind,flags,start,va,_,length,_,_ = struct.unpack_from("<IIQQQQQQ",data,phoff+phsize*index)
            if kind==1 and flags&1 and start<=offset and offset+4<=start+length:
                matching.append(va+offset-start)
        if len(matching)!=1:
            raise ValueError("Місце зміни поза єдиним виконуваним сегментом")
        op=int.from_bytes(original,"little")
        delta=((op&0x3ffffff)^0x2000000)-0x2000000
        if op>>26!=0b100101 or matching[0]+4*delta!=target:
            raise ValueError("Несподівана ціль інструкції BL")

def write_copy(source, destination, restore=False):
    before,after = (CANDIDATE,STOCK) if restore else (STOCK,CANDIDATE)
    data=bytearray(source.read_bytes())
    if hashlib.sha256(data).hexdigest()!=before:
        raise ValueError("SHA-256 вхідного файла не відповідає дозволеній версії")
    verify_layout(data)
    for offset,original,_ in SITES:
        expected,replacement=(NOP,original) if restore else (original,NOP)
        if data[offset:offset+4]!=expected:
            raise ValueError(f"Невідомі початкові байти за {offset:#x}")
        data[offset:offset+4]=replacement
    verify_layout(data)
    if hashlib.sha256(data).hexdigest()!=after:
        raise ValueError("Некоректна контрольна сума результату")
    with destination.open("xb") as output:
        try:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        except BaseException:
            output.close()
            destination.unlink()
            raise
    print(after)

def main(restore=False):
    parser=argparse.ArgumentParser(description="Відновити локальну копію" if restore else __doc__)
    parser.add_argument("source",type=Path)
    parser.add_argument("destination",type=Path)
    args=parser.parse_args()
    write_copy(args.source,args.destination,restore)

if __name__ == "__main__":
    main()
