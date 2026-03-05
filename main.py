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
    print(decoded_data)

    big_endian_data = struct.unpack("<IIII", data[:16])
    print(big_endian_data)

    files = big_endian_data[1]
    multiplier = big_endian_data[2]

    ### write csv
    writer = csv.writer(csvfile)
    writer.writerow([big_endian_data[0], big_endian_data[1], big_endian_data[2], big_endian_data[3]])

    for i in range (0,files): # 500 for testing, actual is files variable
        #next 16 bytes
        data = file.read(16)
        big_endian_data = struct.unpack("<IIII", data[:16])
        print(big_endian_data)

        # detect file_chunks from big_endian_data and show them in offset form and byte form

        bytes = big_endian_data[2]/multiplier

        if big_endian_data[3] == 0:
            print("Uncompressed")
        else:
            print(f"Compressed: {big_endian_data[3]} bytes")

        end_offset = big_endian_data[0] + bytes
        start_offset = big_endian_data[0]
        print(f"Data starts at offset {start_offset} and ends at offset {end_offset}")

        start_byte = big_endian_data[0] * multiplier
        size = big_endian_data[2]
        end_byte = start_byte + size
        print(f"Data starts at {start_byte} bytes and ends at {end_byte} bytes.")

        print("---")

        # save bin files
        current_pos = file.tell()
        file.seek(start_byte)
        chunk = file.read(size)
        with open(f"{OUTPUT}/chunk_{i}.bin","wb") as out:
            out.write(chunk)


        padding_size = (multiplier - (size % multiplier)) % multiplier
        padding = file.read(padding_size)
        print(padding)  # see if it's all zeros

        writer.writerow([big_endian_data[0], big_endian_data[1], big_endian_data[2], big_endian_data[3]])

        file.seek(current_pos)