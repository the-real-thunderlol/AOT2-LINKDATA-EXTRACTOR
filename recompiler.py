import struct
import csv

# for testing. take all files and recompile them with padding set to 00
# after testing, it was found that even after replacing the space between 2 files with 00, game worked fine.
# in fact I skipped the padding of the last file, but it still ran fine.
# it was meaningless data

INPUT_FOLDER = "output/"
OUTPUT = "LINKDATA_A_RECOMPILED.BIN"

with open("toc.csv", "r") as csvfile, open(OUTPUT, "wb") as linkdata:
    reader = csv.reader(csvfile)
    ### first write the header
    for row in reader:
        print(row)
#        print(struct.pack("<IIII", int(row[0]), int(row[1]), int(row[2]), int(row[3])))

        converted = [0,0,0,0]
        converted[0] = struct.pack("<I", int(row[0]))
        converted[1] = struct.pack("<I", int(row[1]))
        converted[2] = struct.pack("<I", int(row[2]))
        converted[3] = struct.pack("<I", int(row[3]))

        print(f"{converted[0]} {converted[1]} {converted[2]} {converted[3]}")

        linkdata.write(converted[0] + converted[1] + converted[2] + converted[3])

### now for every entry after row 1, get offset row[0], get size at row [2] and between data and row 2 fill empty 00s for padding

with open("toc.csv", "r") as csvfile, open(OUTPUT, "r+b") as linkdata:
    reader = csv.reader(csvfile)
    row1 = next(reader)
    files = int(row1[1])
    MULTIPLIER = int(row1[2])

    print(files)

    for i in range (0,files):
        row = next(reader)
        start_byte = int(row[0]) * MULTIPLIER

        linkdata.seek(start_byte)
        with open(f"{INPUT_FOLDER}/chunk_{i}.bin", "rb") as chunk:
            linkdata.write(chunk.read())


import os
ORIGINAL_SIZE = os.path.getsize("LINKDATA_A.BIN")
NEW_FILE_SIZE = os.path.getsize(OUTPUT)

if ORIGINAL_SIZE != NEW_FILE_SIZE:
    print(f"old size {ORIGINAL_SIZE} != new size: {NEW_FILE_SIZE}")
else:
    print("Size's match")