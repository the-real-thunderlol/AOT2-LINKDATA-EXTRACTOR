import struct
import os
import csv
FILE = "LINKDATA_A.BIN"

OUTPUT = "output/"

TOC_OUT = "toc.csv"

os.makedirs(OUTPUT, exist_ok=True)

with open(FILE, "rb") as file, open(TOC_OUT, "w", newline="") as csvfile:

    data = file.read(16)
    #decoded_data = struct.unpack("16s", data)
    decoded_data = data.decode("ascii", errors="ignore")
    # print(decoded_data)

    little_endian_data = struct.unpack("<IIII", data[:16])
    # print(little_endian_data)

    files = little_endian_data[1]
    multiplier = little_endian_data[2]

    ### write csv
    writer = csv.writer(csvfile)
    writer.writerow([little_endian_data[0], files, multiplier, little_endian_data[3]])

    for i in range (0,files): # 500 for testing, actual is files variable
        #next 16 bytes
        data = file.read(16)
        little_endian_data = struct.unpack("<IIII", data[:16])
        # print(little_endian_data)

        # detect file_chunks from little_endian_data and show them in offset form and byte form

        bytes = little_endian_data[2]/multiplier

        if little_endian_data[3] == 0:
            print(f"{i} Uncompressed")
        else:
            print(f"{i} Compressed: {little_endian_data[3]} bytes")

        end_offset = little_endian_data[0] + bytes
        start_offset = little_endian_data[0]
        # print(f"Data starts at offset {start_offset} and ends at offset {end_offset}")

        start_byte = little_endian_data[0] * multiplier
        size = little_endian_data[2]
        end_byte = start_byte + size
        # print(f"Data starts at {start_byte} bytes and ends at {end_byte} bytes.")

        # print("---")

        # save bin files
        current_pos = file.tell()
        file.seek(start_byte)
        chunk = file.read(size)

        extension = "bin"

        if len(chunk) >= 4:
            signature = chunk[:4]

            if signature == b"\x5f\x53\x32\x47": # _S2G
                extension = "s2g"
            elif signature == b"\x44\x58\x42\x43": # DXBC
                extension = "dxbc"
            elif signature == b"\x47\x54\x31\x47": # GT1G
                extension = "g1t"
            elif signature == b"\x54\x4c\x53\x4b": # TLSK
                extension = "tlsk"
            elif signature == b"\x4c\x43\x53\x4b": # LCSK
                extension = "lcsk"
            elif signature == b"\x4d\x44\x4c\x53": # MDLS
                extension = "mdls"
            elif signature == b"\x48\x49\x55\x42": # HIUB
                extension = "hiub"
            elif signature == b"\x48\x57\x59\x58": # HWYX
                extension = "hwyx"
            elif signature == b"\x4d\x45\x31\x47": # ME1G
                extension = "me1g"
            elif signature == b"\x46\x50\x31\x47": # FP1G
                extension = "fp1g"
            elif signature == b"\x4b\x54\x53\x52": # KTSR
                extension = "ktsr"
            elif signature == b"\x41\x54\x53\x4c": # ATSL
                extension = "atsl"
            elif signature == b"\x5f\x4f\x4c\x53": # _OLS
                extension = "ols"
            elif signature == b"\x4b\x54\x53\x43": # KTSC
                extension = "ktsc"
            # elif chunk[0:1] == b"\x78" or (chunk[0:1] == b"\x38" and chunk[8:9] == b"\x78"): # zlib compressed
            # need to use toc.csv in this phase
            # dealing with hundreds of variants
            elif chunk[0:1] == b"\x78" or (chunk[8:9] == b"\x78"):  # zlib compressed
                if chunk[4:8] == b"\x00\x00\x00\x00": # compressed size empty
                    extension = "emptyzlib"
                else:
                    extension = "zlib"
            else:
                extension = "bin"


        with open(f"{OUTPUT}/chunk_{i}.{extension}","wb") as out:
            out.write(chunk)


        padding_size = (multiplier - (size % multiplier)) % multiplier
        padding = file.read(padding_size)
        # print(padding)  # see if it's all zeros

        writer.writerow([little_endian_data[0], little_endian_data[1], little_endian_data[2], little_endian_data[3]])

        file.seek(current_pos)