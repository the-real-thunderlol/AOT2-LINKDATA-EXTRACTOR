#!/usr/bin/env python3
"""
ITERATION 9_B - LINKDATA extractor + recompiler

Commands:
  extract <linkdata.bin> <output_dir>  - Extract all files (decompressed + classified)
  recompile <output_dir> <new_linkdata.bin> - Rebuild exact 1:1 copy from extraction
  verify <original.bin> <recompiled.bin> - Verify byte-for-byte match
"""

# cleansed by claude code into a somewhat more human readable form
# do notice for recompilation the g1t raw files exist as their empty/raw data is around hundreds of megabytes, thus they were excluded from manifest.json.
# manifest.json contains where each file was found
# It is 6:30 am and I think I should sleep.

import struct
import json
import zlib
from pathlib import Path
from typing import List, Dict, Tuple, Optional


# =========================
#  DataTable
# =========================

class DataTable:
    @staticmethod
    def validate(data: bytes) -> bool:
        if len(data) < 12:
            return False
        try:
            count = struct.unpack_from('<I', data, 0)[0]
        except struct.error:
            return False
        if count <= 0 or count > 50000:
            return False
        header_size = 4 + count * 8
        if header_size >= len(data):
            return False
        last_end = 0
        prev_offset = 0
        for i in range(count):
            base = 4 + i * 8
            try:
                offset, size = struct.unpack_from('<II', data, base)
            except struct.error:
                return False
            if size == 0:
                return False
            if offset < header_size:
                return False
            if offset + size > len(data):
                return False
            if i > 0 and offset < prev_offset:
                return False
            prev_offset = offset
            end = offset + size
            if end > last_end:
                last_end = end
        if last_end < len(data) * 0.25:
            return False
        return True

    @staticmethod
    def extract(data: bytes) -> List[bytes]:
        entries = []
        if len(data) < 4:
            return entries
        count = struct.unpack_from('<I', data, 0)[0]
        header_size = 4 + count * 8
        if count <= 0 or header_size >= len(data):
            return entries
        for i in range(count):
            base = 4 + i * 8
            if base + 8 > len(data):
                break
            offset, size = struct.unpack_from('<II', data, base)
            if size == 0 or offset + size > len(data):
                continue
            entries.append(data[offset:offset + size])
        return entries


# ==============================
#  PointerBundle
# ==============================

class PointerBundle:
    @staticmethod
    def validate(data: bytes) -> bool:
        if len(data) < 8:
            return False
        try:
            count = struct.unpack_from('<I', data, 0)[0]
        except struct.error:
            return False
        if count <= 0 or count > 4096:
            return False
        header_size = 4 + count * 4
        if header_size >= len(data):
            return False
        prev_ptr = 0
        last_ptr = 0
        for i in range(count):
            ptr_off = 4 + i * 4
            if ptr_off + 4 > len(data):
                return False
            ptr = struct.unpack_from('<I', data, ptr_off)[0]
            if ptr < header_size or ptr >= len(data):
                return False
            if i > 0 and ptr <= prev_ptr:
                return False
            prev_ptr = ptr
            last_ptr = ptr
        if (len(data) - last_ptr) / max(1, (count // 2)) < 8:
            return False
        return True

    @staticmethod
    def extract(data: bytes) -> List[bytes]:
        entries = []
        if len(data) < 8:
            return entries
        count = struct.unpack_from('<I', data, 0)[0]
        header_size = 4 + count * 4
        if count <= 0 or header_size >= len(data):
            return entries
        pointers = []
        for i in range(count):
            ptr_off = 4 + i * 4
            if ptr_off + 4 > len(data):
                break
            pointers.append(struct.unpack_from('<I', data, ptr_off)[0])
        for i, start in enumerate(pointers):
            end = pointers[i + 1] if i + 1 < len(pointers) else len(data)
            if start < len(data) and end > start:
                entries.append(data[start:end])
        return entries


# ==========================
#  G1T helper
# ==========================

class G1TExtractor:
    @staticmethod
    def is_g1t(data: bytes) -> bool:
        if len(data) < 8 or data[0:4] != b'GT1G':
            return False
        return all(0x30 <= b <= 0x39 for b in data[4:8])


# ==========================
#  Internal Block Classifier (Iteration 09)
# ==========================

class InternalBlockClassifier09:
    @staticmethod
    def classify(data: bytes) -> Optional[str]:
        if len(data) == 0:
            return "empty_placeholder"

        if len(data) < 16:
            if InternalBlockClassifier09._is_pack_stub(data):
                return "pack_stub_small"
            return "tiny_data"

        # High-zero padding
        if InternalBlockClassifier09._is_pack_stub(data):
            return "pack_stub"

        # NEW: Sparse data structures (medium zero content, large files)
        if InternalBlockClassifier09._is_sparse_data(data):
            return "sparse_data"

        # NEW: Float array data
        if InternalBlockClassifier09._is_float_array(data):
            return "float_array"

        # NEW: Offset table structures
        if InternalBlockClassifier09._is_offset_table(data):
            return "offset_table"

        # HIUB magic
        if data[0:4] == b'HIUB':
            return "hiub_data"

        # Structured 02 01 format
        if InternalBlockClassifier09._is_structured_0201(data):
            return "structured_0201"

        # Large count structures
        if InternalBlockClassifier09._is_large_count_struct(data):
            return "record_table"

        # Effect/color animation data
        if InternalBlockClassifier09._is_effect_color_data(data):
            return "effect_color_data"

        # Null header blocks
        if InternalBlockClassifier09._is_null_header_block(data):
            return "data_block_null"

        # Small count structures
        if InternalBlockClassifier09._is_small_count_block(data):
            return "param_table_small"

        # Generic count header blocks
        if InternalBlockClassifier09._is_count_header_block(data):
            return "param_array"

        # Effect pack
        if InternalBlockClassifier09._is_effect_param(data):
            return "effect_param"
        if InternalBlockClassifier09._is_effect_curve(data):
            return "effect_curve"

        # Shader
        if InternalBlockClassifier09._is_shader_code(data):
            return "shader_code"

        # MDLPACK
        if InternalBlockClassifier09._is_mdl_mesh(data):
            return "mdl_mesh"
        if InternalBlockClassifier09._is_mdl_geo_large(data):
            return "mdl_geo_large"
        if InternalBlockClassifier09._is_mdl_geo_block(data):
            return "mdl_geo_block"

        # Collision / physics
        if InternalBlockClassifier09._is_col_collision(data):
            return "col_collision"
        if InternalBlockClassifier09._is_col_collision_tree(data):
            return "col_collision_tree"
        if InternalBlockClassifier09._is_col_collision_nodes(data):
            return "col_collision_nodes"
        if InternalBlockClassifier09._is_col_collision_smalltree(data):
            return "col_collision_smalltree"
        if InternalBlockClassifier09._is_col_collision_meta(data):
            return "col_collision_meta"

        if InternalBlockClassifier09._is_td_physics(data):
            return "td_physics"
        if InternalBlockClassifier09._is_td_physics_grid(data):
            return "td_physics_grid"

        # ASCII data
        if InternalBlockClassifier09._is_ascii_data(data):
            return "ascii_data"

        # Count=1 small
        if InternalBlockClassifier09._is_count_one_small(data):
            return "single_record"

        # Fallback: any remaining data gets generic classification
        return "generic_data"

    # ---------- NEW: Sparse data ----------

    @staticmethod
    def _is_sparse_data(d: bytes) -> bool:
        if len(d) > 100000:
            zero_ratio = d.count(0) / len(d)
            if 0.20 <= zero_ratio <= 0.60:
                return True
        return False

    # ---------- NEW: Float array data ----------

    @staticmethod
    def _is_float_array(d: bytes) -> bool:
        if len(d) >= 32:
            first_dword = struct.unpack_from('<I', d, 0)[0]
            # Count between 100-500, followed by zeros, then float-like data
            if 100 <= first_dword <= 500 and d[4:8] == b'\x00\x00\x00\x00':
                # Check if data after header looks like floats
                if len(d) >= 32:
                    # Look for non-zero data after the header that's not all zeros
                    sample = d[24:32]
                    if sample != b'\x00' * 8 and d.count(0) / len(d) < 0.1:
                        return True
        return False

    # ---------- NEW: Offset table ----------

    @staticmethod
    def _is_offset_table(d: bytes) -> bool:
        if len(d) > 1000000:  # Large files
            first_dword = struct.unpack_from('<I', d, 0)[0]
            # Reasonable count followed by offset-like values
            if 1000 <= first_dword <= 50000:
                return True
        return False

    # ---------- Structured 02 01 format ----------

    @staticmethod
    def _is_structured_0201(d: bytes) -> bool:
        return len(d) >= 16 and d[4:8] == b'\x02\x01\x00\x00'

    # ---------- Large count structures ----------

    @staticmethod
    def _is_large_count_struct(d: bytes) -> bool:
        if len(d) >= 16:
            first_dword = struct.unpack_from('<I', d, 0)[0]
            if 128 <= first_dword <= 10000 and d[4:8] == b'\x00\x00\x00\x00':
                zero_ratio = d.count(0) / len(d)
                if 0.4 <= zero_ratio <= 0.85:
                    return True
        return False

    # ---------- Effect/color data ----------

    @staticmethod
    def _is_effect_color_data(d: bytes) -> bool:
        if len(d) > 1000:
            if d[0] in range(0x20, 0x40) and d[2] in range(0x70, 0x80):
                return True
            if d[0:4] == b'\x00\x80\x01\x44':
                return True
        return False

    # ---------- Count=1 small ----------

    @staticmethod
    def _is_count_one_small(d: bytes) -> bool:
        return len(d) >= 16 and len(d) <= 256 and d[0:4] == b'\x01\x00\x00\x00' and d[4:8] == b'\x00\x00\x00\x00'

    # ---------- Null header blocks ----------

    @staticmethod
    def _is_null_header_block(d: bytes) -> bool:
        if len(d) >= 8 and d[0:4] == b'\x00\x00\x00\x00':
            second_dword = struct.unpack_from('<I', d, 4)[0]
            return 0 < second_dword < len(d) * 2
        return False

    # ---------- Small count blocks ----------

    @staticmethod
    def _is_small_count_block(d: bytes) -> bool:
        return len(d) >= 16 and d[0:4] == b'\x02\x00\x00\x00'

    # ---------- Generic count header ----------

    @staticmethod
    def _is_count_header_block(d: bytes) -> bool:
        if len(d) >= 16:
            first_dword = struct.unpack_from('<I', d, 0)[0]
            return 3 <= first_dword <= 127 and d[4:8] == b'\x00\x00\x00\x00'
        return False

    # ---------- Pack stub ----------

    @staticmethod
    def _is_pack_stub(d: bytes) -> bool:
        if len(d) == 0:
            return False
        zero_ratio = d.count(0) / len(d)
        if len(d) <= 64 and zero_ratio > 0.7:
            return True
        if len(d) <= 32768 and zero_ratio > 0.80:
            return True
        return False

    # ---------- ASCII data ----------

    @staticmethod
    def _is_ascii_data(d: bytes) -> bool:
        if len(d) < 16:
            return False
        printable = sum(1 for b in d[:256] if 0x20 <= b <= 0x7E or b in (0x0A, 0x0D, 0x09))
        return printable / min(len(d), 256) > 0.8

    # ---------- Effectpack ----------

    @staticmethod
    def _is_effect_param(d: bytes) -> bool:
        return b'\x00\x00\xff\x00' in d[:256] or d[0] in (0x27, 0x28)

    @staticmethod
    def _is_effect_curve(d: bytes) -> bool:
        return b'\xff\x00\x00\x00' in d[:512] and b'\xff\xff\xff\xff' in d[:512]

    # ---------- Shaderpack ----------

    @staticmethod
    def _is_shader_code(d: bytes) -> bool:
        return b'\xff\xff\xff\xff' in d[:256] and b'\x00\x00\x01\x00' in d[:256]

    # ---------- MDLPACK ----------

    @staticmethod
    def _is_mdl_mesh(d: bytes) -> bool:
        h = d[0:4]
        if h in (b'\xF3\x09\x00\x00', b'\x56\x0A\x00\x00'):
            return True
        return len(d) > 20000 and b'\x5A\x70' in d[:1024]

    @staticmethod
    def _is_mdl_geo_large(d: bytes) -> bool:
        h = d[0:4]
        if h in (b'\x0F\x1F\x00\x00', b'\x52\x1E\x00\x00', b'\xB3\x14\x00\x00'):
            return True
        return len(d) > 250000 and b'\xff\xff\xff\xff' in d[:4096]

    @staticmethod
    def _is_mdl_geo_block(d: bytes) -> bool:
        return 40000 < len(d) <= 250000 and b'\xff\xff\xff\xff' in d[:4096]

    # ---------- Colpack ----------

    @staticmethod
    def _is_col_collision(d: bytes) -> bool:
        return len(d) >= 4 and d[0:4] == b'\x01\x00\xd0\x07'

    @staticmethod
    def _is_col_collision_tree(d: bytes) -> bool:
        return len(d) > 60000 and d[0:4] == b'\xDC\x07\x00\x00'

    @staticmethod
    def _is_col_collision_nodes(d: bytes) -> bool:
        return len(d) > 4000 and d[0:4] == b'\xEC\x05\x00\x00'

    @staticmethod
    def _is_col_collision_smalltree(d: bytes) -> bool:
        return 2000 < len(d) < 10000 and d[0:4] == b'\xF7\x03\x00\x00'

    @staticmethod
    def _is_col_collision_meta(d: bytes) -> bool:
        return len(d) >= 4 and d[0:4] == b'\x50\x00\x00\x00'

    # ---------- TDPACK / Physics ----------

    @staticmethod
    def _is_td_physics(d: bytes) -> bool:
        return b'\x01\x00\xff\xff' in d[:128]

    @staticmethod
    def _is_td_physics_grid(d: bytes) -> bool:
        if len(d) > 1000 and d[0:4] == b'\xA7\x01\x00\x00':
            return True
        return len(d) > 8000 and d[0:4] == b'\x08\x0C\x00\x00'


# ==========================
#  File format detector
# ==========================

class FileFormatDetectorV3:
    SIGNATURES = {
        b'GT1G': 'g1t', b'_M1G': 'g1m', b'_S2G': 'g1s', b'ME1G': 'g1em',
        b'_A1G': 'g1a', b'_A2G': 'g1a', b'XF1G': 'g1fx', b'OC1G': 'g1c',
        b'_L1G': 'g1l', b'_N1G': 'g1n', b'_H1G': 'g1h', b'SV1G': 'g1vs',
        b'LCSK': 'kscl', b'TLSK': 'kslt', b'KTSR': 'ktsl2stbin',
        b'KTSC': 'ktsl2asbin', b'KTSS': 'ktss', b'KOVS': 'kvs',
        b'_SPK': 'postfx', b'_OLS': 'sebin', b'OggS': 'ogg', b'RIFF': 'wave',
        b'1DHW': 'sed', b'_HBW': 'wbh', b'_DBW': 'wbd',
        b'KPMG': 'gmpk', b'KPML': 'lmpk', b'KPAG': 'gapk', b'KPEG': 'gepk',
        b'0KPB': 'bpk', b'KPTR': 'rtrpk',
        b'KLMD': 'mdlk', b'RLDM': 'mdlpack', b'TLDM': 'mdltexpack',
        b'GRAXE': 'exarg', b'RFFE': 'effectpack', b'DAEH': 'exhead',
        b'RRRT': 'ktfkpack', b'RLOC': 'colpack', b'APDT': 'tdpack',
        b'_DRK': 'rdb', b'IDRK': 'rdb.bin', b'PDRK': 'fdata', b'_RNK': 'name',
        b'IRNK': 'name.bin', b'_DOK': 'kidsobjdb', b'IDOK': 'kidsobjdb.bin',
        b'RDOK': 'kidsobjdb.bin',
        b'MDLS': 'mdls', b'DXBC': 'dxbc', b'FP1G': 'fp1g', b'HWYX': 'hwyx',
        b'SCM_': 'scm', b'DLV0': 'dlv0', b'DLV4': 'dlv4',
        b'SV00': 'sv00', b'SV01': 'sv01', b'SV02': 'sv02', b'SV03': 'sv03',
        b'SV20': 'sv20', b'SV30': 'sv30', b'SV40': 'sv40', b'SV41': 'sv41',
        b'Act_': 'act', b'ET00': 'et00', b'ET01': 'et01', b'ET02': 'et02',
        b'ET03': 'et03', b'FT02': 'ft02',
        b'SARC': 'sarc', b'CRAE': 'elixir', b'SPKG': 'spkg', b'SCEN': 'scene',
        b'KPS3': 'shaderpack', b'QGWS': 'swg', b'EVIR': 'river', b'BGIR': 'rig',
        b'RTRE': 'ertr', b'DATD': 'datd', b'D0CL': 'lcd0', b'HDDB': 'hdb',
        b'RTXE': 'extra', b'LLOC': 'coll', b'ONUN': 'nuno', b'VNUN': 'nunv',
        b'SNUN': 'nuns', b'TFOS': 'soft', b'RIAH': 'hair', b'TNOC': 'cont',
        b'pkgi': 'pkginfo', b'DDS ': 'dds', b'char': 'chardata', b'clip': 'clip',
        b'body': 'bodybase', b'MSBP': 'material', b'tdpa': 'tdpack',
        b'HIUB': 'hiub',
    }

    SPECIAL_SIGNATURES = {
        b'\x1A\x45\xDF\xA3': 'webm',
        b'0\x26\xB2\x75': 'wmv',
    }

    @staticmethod
    def detect_primary(data: bytes) -> Tuple[str, bool, int]:
        if len(data) < 4:
            return 'bin', False, 0
        magic = data[:4]
        if magic in FileFormatDetectorV3.SIGNATURES:
            return FileFormatDetectorV3.SIGNATURES[magic], False, 0
        if magic in FileFormatDetectorV3.SPECIAL_SIGNATURES:
            return FileFormatDetectorV3.SPECIAL_SIGNATURES[magic], False, 0
        if PointerBundle.validate(data):
            return 'ptrbundle', True, 0
        if DataTable.validate(data):
            return 'datatable', True, 0
        if data[0:4] in (b'\x00\x00\x01\x00', b'\x00\x00\x02\x00'):
            return 'gz', False, 0
        return 'bin', False, 0

    @staticmethod
    def deep_scan(data: bytes, max_scan: int = 0x1000) -> Tuple[str, bool, int]:
        view = data[:max_scan]
        best_match = None
        for sig, fmt in FileFormatDetectorV3.SIGNATURES.items():
            idx = view.find(sig)
            if idx != -1 and (best_match is None or idx < best_match[0]):
                best_match = (idx, fmt)
        if best_match is None:
            return 'bin', False, 0
        return best_match[1], False, best_match[0]

    @staticmethod
    def detect(data: bytes) -> Tuple[str, bool, int]:
        fmt, is_container, offset = FileFormatDetectorV3.detect_primary(data)
        if fmt != 'bin':
            return fmt, is_container, offset
        fmt2, _, off2 = FileFormatDetectorV3.deep_scan(data)
        if fmt2 != 'bin':
            return fmt2, False, off2
        return 'bin', False, 0


# ==========================
#  LINKDATA extractor/recompiler v9_b
# ==========================

class LINKDATA_Iteration9B:
    def __init__(self):
        self.header: Optional[Dict] = None
        self.entries: List[Dict] = []
        self.extraction_dir: Optional[Path] = None
        self.g1t_counter: int = 10000

    def decompress_stream_chunked(self, data: bytes) -> Optional[bytes]:
        try:
            import lz4.block as lz4b
        except ImportError:
            lz4b = None

        if len(data) < 4:
            return None

        result = bytearray()
        try:
            stored_size = struct.unpack_from('<I', data, 0)[0]
        except struct.error:
            return None

        offset = 4
        if stored_size > len(data):
            stored_size = len(data)

        try:
            while offset < stored_size:
                if offset + 4 > len(data):
                    break
                chunk_size_raw = struct.unpack_from('<i', data, offset)[0]
                offset += 4
                if chunk_size_raw == 0:
                    break
                chunk_size = abs(chunk_size_raw)
                if offset + chunk_size > len(data):
                    break
                chunk_data = data[offset:offset + chunk_size]
                offset += chunk_size
                if chunk_size_raw > 0:
                    if lz4b is None:
                        return None
                    result.extend(lz4b.decompress(chunk_data))
                else:
                    result.extend(zlib.decompress(chunk_data))
        except Exception:
            return None

        return bytes(result) if result else None

    def decompress_header_zlib(self, data: bytes) -> Optional[bytes]:
        """Handle files with format [dec_size:4][comp_size:4][78 DA zlib...]"""
        if len(data) < 10:
            return None

        # Check for zlib magic at offset 8
        if data[8:10] not in (b'\x78\xda', b'\x78\x9c', b'\x78\x01', b'\x78\x5e'):
            return None

        try:
            decompressed = zlib.decompress(data[8:])
            return decompressed
        except Exception:
            return None

    def decompress_stream_zlib_fallback(self, data: bytes) -> Optional[bytes]:
        # Scan for zlib magic at common offsets
        for start in [0, 4, 8, 12, 16, 20, 24]:
            if start >= len(data):
                continue
            for i in range(min(64, len(data) - start - 1)):
                pos = start + i
                if pos + 2 > len(data):
                    break
                if data[pos] == 0x78 and data[pos + 1] in (0xda, 0x9c, 0x01, 0x5e):
                    try:
                        dec = zlib.decompress(data[pos:])
                        if dec:
                            return dec
                    except Exception:
                        continue
        return None

    def decompress_entry(self, compressed_data: bytes, decompressed_size: int) -> Tuple[bytes, str, int]:
        # Try chunked first
        dec = self.decompress_stream_chunked(compressed_data)
        if dec is not None:
            return dec, "chunked", len(dec)

        # Try header+zlib format [dec_size][comp_size][zlib]
        dec_hdr = self.decompress_header_zlib(compressed_data)
        if dec_hdr is not None:
            return dec_hdr, "header_zlib", len(dec_hdr)

        # Try general zlib fallback
        dec2 = self.decompress_stream_zlib_fallback(compressed_data)
        if dec2 is not None:
            return dec2, "zlib_fallback", len(dec2)

        if decompressed_size > 0:
            return compressed_data, "failed", 0
        return compressed_data, "none", 0

    def _ensure_dirs(self, root: Path) -> Dict[str, Path]:
        formats_dir = root / 'formats'
        formats_dir.mkdir(exist_ok=True)
        subdirs = ['G1T', 'unknown', 'effect_sub', 'shader_sub', 'mdl_sub',
                   'phys_sub', 'stub_sub', 'data_sub']
        result = {"formats": formats_dir}
        for subdir in subdirs:
            path = formats_dir / subdir
            path.mkdir(exist_ok=True)
            result[subdir.lower()] = path
        return result

    def _save_g1t(self, g1t_data: bytes) -> Dict:
        dirs = self._ensure_dirs(self.extraction_dir)
        g1t_number = self.g1t_counter
        self.g1t_counter += 1
        g1t_file = dirs["g1t"] / f"{g1t_number}.g1t"
        with open(g1t_file, 'wb') as f:
            f.write(g1t_data)
        return {"type": "file", "format": "g1t", "path": str(g1t_file.relative_to(self.extraction_dir))}

    def _route_internal_subclass(self, subclass: str, data: bytes, idx: int) -> str:
        formats_dir = self.extraction_dir / 'formats'
        if subclass.startswith("effect_"):
            base_dir = formats_dir / 'effect_sub'
        elif subclass.startswith("shader_"):
            base_dir = formats_dir / 'shader_sub'
        elif subclass.startswith("mdl_"):
            base_dir = formats_dir / 'mdl_sub'
        elif subclass.startswith("col_") or subclass.startswith("td_"):
            base_dir = formats_dir / 'phys_sub'
        elif "stub" in subclass or subclass == "empty_placeholder":
            base_dir = formats_dir / 'stub_sub'
        else:
            base_dir = formats_dir / 'data_sub'
        base_dir.mkdir(exist_ok=True)
        out_file = base_dir / f"{idx}.{subclass}.bin"
        with open(out_file, 'wb') as f:
            f.write(data)
        return str(out_file.relative_to(self.extraction_dir))

    def _extract_container(self, data: bytes, fmt: str, out_dir: Path, depth: int) -> Dict:
        meta = {"type": fmt, "children": []}
        entries = PointerBundle.extract(data) if fmt == 'ptrbundle' else DataTable.extract(data)
        if not entries:
            return meta
        out_dir.mkdir(parents=True, exist_ok=True)
        for idx, entry_data in enumerate(entries):
            if not entry_data or len(entry_data) < 16:
                continue
            entry_fmt, is_cont, off = FileFormatDetectorV3.detect(entry_data)
            if entry_fmt == 'g1t':
                g1t_block = entry_data[off:] if off > 0 else entry_data
                if G1TExtractor.is_g1t(g1t_block):
                    child_info = self._save_g1t(g1t_block)
                    child_info["index"] = idx
                    meta["children"].append(child_info)
                    continue
            if is_cont and depth < 3:
                child_meta = self._extract_container(entry_data[off:] if off > 0 else entry_data,
                                                     entry_fmt, out_dir / f"{idx}.{entry_fmt}", depth + 1)
                child_meta["index"] = idx
                meta["children"].append(child_meta)
            else:
                file_path = out_dir / f"{idx}.{entry_fmt if entry_fmt != 'bin' else 'bin'}"
                with open(file_path, 'wb') as f:
                    f.write(entry_data)
                meta["children"].append({"type": "file", "format": entry_fmt, "index": idx,
                                        "path": str(file_path.relative_to(self.extraction_dir))})
        return meta

    def extract(self, linkdata_path: str, output_dir: str):
        linkdata_path = Path(linkdata_path)
        out_root = Path(output_dir)
        out_root.mkdir(parents=True, exist_ok=True)
        self.extraction_dir = out_root
        dirs = self._ensure_dirs(out_root)

        manifest = {
            "iteration": "9_b",
            "linkdata_file": str(linkdata_path),
            "source_size": linkdata_path.stat().st_size,
            "header": None,
            "structure": None,
            "gaps": [],
            "files": []
        }
        format_stats: Dict[str, int] = {}

        with open(linkdata_path, 'rb') as f:
            # Read header
            header_data = f.read(16)
            data_type, entry_count, offset_multiplier, reserved = struct.unpack('<IIII', header_data)
            self.header = {
                "data_type": data_type,
                "entry_count": entry_count,
                "offset_multiplier": offset_multiplier,
                "reserved": reserved,
                "header_raw": header_data.hex()
            }
            manifest["header"] = self.header

            print(f"[*] LINKDATA Header:")
            print(f"    Data Type: {data_type}")
            print(f"    Entry Count: {entry_count}")
            print(f"    Offset Multiplier: {offset_multiplier}")

            # Read entry table
            entry_table_size = entry_count * 16
            for i in range(entry_count):
                entry_data = f.read(16)
                offset, reserved_field, size, decomp_size = struct.unpack('<IiIi', entry_data)
                self.entries.append({
                    "index": i,
                    "offset": offset,
                    "reserved": reserved_field,
                    "size": size,
                    "decompressed_size": decomp_size,
                    "entry_raw": entry_data.hex()
                })

            data_section_start = 16 + entry_table_size

            # Extract each file
            print(f"[*] Extracting {entry_count} files...")
            for entry in self.entries:
                idx = entry["index"]
                if idx % 1000 == 0:
                    print(f"    Processing file {idx}/{entry_count}...")

                actual_offset = entry["offset"] * offset_multiplier
                f.seek(actual_offset)
                compressed_data = f.read(entry["size"])

                # Decompress and classify
                content, comp_label, actual_dec = self.decompress_entry(compressed_data, entry["decompressed_size"])
                fmt, is_container, off = FileFormatDetectorV3.detect(content)

                subclass = None
                if fmt == 'bin':
                    subclass = InternalBlockClassifier09.classify(content)
                    if subclass:
                        fmt = subclass

                format_stats[fmt] = format_stats.get(fmt, 0) + 1

                file_record = {
                    "index": idx,
                    "format": fmt,
                    "compression": comp_label,
                    "size": entry["size"],
                    "decompressed_size": actual_dec,
                    "offset": entry["offset"],
                    "offset_actual": actual_offset,
                    "reserved": entry["reserved"],
                    "entry_raw": entry["entry_raw"]
                }

                if fmt == 'g1t':
                    g1t_block = content[off:] if off > 0 else content
                    if G1TExtractor.is_g1t(g1t_block):
                        # Save decompressed G1T for editing
                        info = self._save_g1t(g1t_block)
                        file_record["g1t_path"] = info["path"]
                        # Save compressed data for recompilation in same G1T folder
                        raw_file = dirs["g1t"] / f"{idx}.raw.bin"
                        with open(raw_file, 'wb') as rf:
                            rf.write(compressed_data)
                        file_record["output_path"] = str(raw_file.relative_to(out_root))
                        manifest["files"].append(file_record)
                        continue

                if is_container:
                    format_dir = dirs["formats"] / fmt.upper()
                    format_dir.mkdir(exist_ok=True)
                    comp_file = format_dir / f"{idx}.{fmt}.bin"
                    with open(comp_file, 'wb') as out_f:
                        out_f.write(compressed_data)
                    file_record["output_path"] = str(comp_file.relative_to(out_root))
                    container_dir = format_dir / f"{idx}.{fmt}"
                    container_meta = self._extract_container(content[off:] if off > 0 else content,
                                                            fmt, container_dir, 1)
                    with open(container_dir.with_suffix('.meta.json'), 'w') as mf:
                        json.dump(container_meta, mf, indent=2)
                    manifest["files"].append(file_record)
                    continue

                if subclass:
                    out_rel = self._route_internal_subclass(subclass, compressed_data, idx)
                    file_record["output_path"] = out_rel
                    manifest["files"].append(file_record)
                    continue

                # Known formats - save to their format folder
                format_dir = dirs["formats"] / fmt.upper()
                format_dir.mkdir(exist_ok=True)
                out_file = format_dir / f"{idx}.{fmt}"
                with open(out_file, 'wb') as out_f:
                    out_f.write(compressed_data)
                file_record["output_path"] = str(out_file.relative_to(out_root))
                manifest["files"].append(file_record)

            # Calculate structure info
            last_entry = max(self.entries, key=lambda e: e["offset"] * offset_multiplier + e["size"])
            data_end = last_entry["offset"] * offset_multiplier + last_entry["size"]

            f.seek(0, 2)
            file_size = f.tell()
            padding_size = file_size - data_end

            manifest["structure"] = {
                "header_size": 16,
                "entry_table_size": entry_table_size,
                "data_section_start": data_section_start,
                "data_end": data_end,
                "file_size": file_size,
                "padding_size": padding_size
            }

            # Save end padding if present
            if padding_size > 0:
                f.seek(data_end)
                padding_data = f.read(padding_size)
                padding_file = out_root / 'padding.bin'
                with open(padding_file, 'wb') as pf:
                    pf.write(padding_data)
                manifest["structure"]["padding_file"] = "padding.bin"
                print(f"[*] Saved {padding_size} bytes of end padding")

            # Detect and save inter-entry gaps
            gaps_dir = out_root / 'gaps'
            gaps_dir.mkdir(exist_ok=True)

            sorted_entries = sorted(self.entries, key=lambda e: e["offset"] * offset_multiplier)
            gaps = []

            for i in range(len(sorted_entries) - 1):
                curr_entry = sorted_entries[i]
                next_entry = sorted_entries[i + 1]

                curr_end = curr_entry["offset"] * offset_multiplier + curr_entry["size"]
                next_start = next_entry["offset"] * offset_multiplier

                if next_start > curr_end:
                    gap_size = next_start - curr_end
                    f.seek(curr_end)
                    gap_data = f.read(gap_size)

                    gap_file = gaps_dir / f"gap_{curr_entry['index']}_{next_entry['index']}.bin"
                    with open(gap_file, 'wb') as gf:
                        gf.write(gap_data)

                    gaps.append({
                        "after_entry": curr_entry["index"],
                        "before_entry": next_entry["index"],
                        "offset": curr_end,
                        "size": gap_size,
                        "file": f"gaps/gap_{curr_entry['index']}_{next_entry['index']}.bin"
                    })

            manifest["gaps"] = gaps
            print(f"[*] Saved {len(gaps)} inter-entry gaps ({sum(g['size'] for g in gaps):,} bytes total)")

        # Save manifest
        manifest_path = out_root / 'manifest_iteration_9b.json'
        with open(manifest_path, 'w', encoding='utf-8') as mf:
            json.dump(manifest, mf, indent=2)

        print(f"\n[+] ITERATION 9_B: Extracted {len(self.entries)} entries")
        print(f"    Output directory: {out_root}")
        print(f"    Original file size: {file_size:,} bytes")
        print(f"    Manifest: {manifest_path}")

        print("\n[*] Format statistics:")
        for fmt, count in sorted(format_stats.items(), key=lambda x: x[1], reverse=True):
            pct = (count / len(self.entries)) * 100
            print(f"    {fmt.upper():20s}: {count:5d} files ({pct:5.2f}%)")

    def recompile(self, input_dir: str, output_path: str):
        input_dir = Path(input_dir)
        output_path = Path(output_path)

        manifest_path = input_dir / 'manifest_iteration_9b.json'
        if not manifest_path.exists():
            raise RuntimeError(f"Manifest not found: {manifest_path}")

        print(f"[*] Loading manifest: {manifest_path}")
        with open(manifest_path, 'r', encoding='utf-8') as mf:
            manifest = json.load(mf)

        header = manifest["header"]
        entries = manifest["files"]
        structure = manifest["structure"]

        entry_count = header["entry_count"]
        offset_multiplier = header["offset_multiplier"]
        expected_size = structure["file_size"]

        print(f"[*] Recompiling LINKDATA:")
        print(f"    Entries: {entry_count}")
        print(f"    Expected size: {expected_size:,} bytes")

        with open(output_path, 'wb') as out:
            # Write header from raw hex
            header_raw = bytes.fromhex(header["header_raw"])
            out.write(header_raw)
            print(f"[*] Wrote header: {len(header_raw)} bytes")

            # Write entry table
            print(f"[*] Writing entry table ({entry_count} entries)...")
            for entry in entries:
                entry_raw = bytes.fromhex(entry["entry_raw"])
                out.write(entry_raw)

            current_pos = out.tell()
            assert current_pos == structure["data_section_start"], \
                f"Position mismatch: {current_pos} vs {structure['data_section_start']}"

            # Write file data at correct offsets
            print(f"[*] Writing {entry_count} files...")

            sorted_entries = sorted(entries, key=lambda e: e["offset_actual"])

            # Build gap lookup by offset
            gaps = manifest.get("gaps", [])
            gap_lookup = {g["offset"]: g for g in gaps}

            for entry in sorted_entries:
                idx = entry["index"]
                if idx % 1000 == 0:
                    print(f"    Writing file {idx}...")

                target_offset = entry["offset_actual"]

                current_pos = out.tell()
                if current_pos < target_offset:
                    if current_pos in gap_lookup:
                        gap = gap_lookup[current_pos]
                        gap_file = input_dir / gap["file"]
                        with open(gap_file, 'rb') as gf:
                            gap_data = gf.read()
                        out.write(gap_data)
                    else:
                        padding_needed = target_offset - current_pos
                        out.write(b'\x00' * padding_needed)
                elif current_pos > target_offset:
                    raise RuntimeError(f"Position overflow at entry {idx}: {current_pos} > {target_offset}")

                data_file = input_dir / entry["output_path"]
                with open(data_file, 'rb') as rf:
                    raw_data = rf.read()

                if len(raw_data) != entry["size"]:
                    raise RuntimeError(f"Size mismatch for entry {idx}: {len(raw_data)} vs {entry['size']}")

                out.write(raw_data)

            # Write end padding if present
            if "padding_file" in structure:
                padding_file = input_dir / structure["padding_file"]
                if padding_file.exists():
                    current_pos = out.tell()
                    expected_padding_start = structure["data_end"]

                    if current_pos < expected_padding_start:
                        out.write(b'\x00' * (expected_padding_start - current_pos))

                    with open(padding_file, 'rb') as pf:
                        padding_data = pf.read()
                    out.write(padding_data)
                    print(f"[*] Wrote end padding: {len(padding_data)} bytes")

            final_size = out.tell()

            if final_size < expected_size:
                out.write(b'\x00' * (expected_size - final_size))
                final_size = expected_size

        actual_size = output_path.stat().st_size
        print(f"\n[+] Recompilation complete!")
        print(f"    Output file: {output_path}")
        print(f"    Output size: {actual_size:,} bytes")
        print(f"    Expected size: {expected_size:,} bytes")

        if actual_size == expected_size:
            print(f"    Status: SIZE MATCH!")
        else:
            print(f"    Status: SIZE MISMATCH! Difference: {actual_size - expected_size} bytes")

        return actual_size == expected_size

    def verify(self, original_path: str, recompiled_path: str):
        original_path = Path(original_path)
        recompiled_path = Path(recompiled_path)

        orig_size = original_path.stat().st_size
        recomp_size = recompiled_path.stat().st_size

        print(f"[*] Verifying files:")
        print(f"    Original: {original_path} ({orig_size:,} bytes)")
        print(f"    Recompiled: {recompiled_path} ({recomp_size:,} bytes)")

        if orig_size != recomp_size:
            print(f"[!] SIZE MISMATCH: {orig_size} vs {recomp_size}")
            return False

        chunk_size = 1024 * 1024
        mismatches = []

        with open(original_path, 'rb') as orig, open(recompiled_path, 'rb') as recomp:
            offset = 0
            while True:
                orig_chunk = orig.read(chunk_size)
                recomp_chunk = recomp.read(chunk_size)

                if not orig_chunk and not recomp_chunk:
                    break

                if orig_chunk != recomp_chunk:
                    for i, (a, b) in enumerate(zip(orig_chunk, recomp_chunk)):
                        if a != b:
                            mismatches.append(offset + i)
                            if len(mismatches) >= 10:
                                break
                    if len(mismatches) >= 10:
                        break

                offset += len(orig_chunk)
                if offset % (100 * 1024 * 1024) == 0:
                    print(f"    Verified {offset // (1024*1024)} MB...")

        if mismatches:
            print(f"[!] CONTENT MISMATCH at offsets: {mismatches[:10]}")
            return False

        print(f"[+] FILES ARE IDENTICAL!")
        return True


def main():
    import sys

    if len(sys.argv) < 2:
        print("ITERATION 9_B - LINKDATA Extractor + Recompiler")
        print()
        print("Usage:")
        print("  iteration_9_b.py extract <linkdata.bin> <output_dir>")
        print("  iteration_9_b.py recompile <output_dir> <new_linkdata.bin>")
        print("  iteration_9_b.py verify <original.bin> <recompiled.bin>")
        sys.exit(1)

    cmd = sys.argv[1].lower()
    tool = LINKDATA_Iteration9B()

    if cmd == "extract":
        if len(sys.argv) < 4:
            print("Usage: iteration_9_b.py extract <linkdata.bin> <output_dir>")
            sys.exit(1)
        tool.extract(sys.argv[2], sys.argv[3])

    elif cmd == "recompile":
        if len(sys.argv) < 4:
            print("Usage: iteration_9_b.py recompile <output_dir> <new_linkdata.bin>")
            sys.exit(1)
        tool.recompile(sys.argv[2], sys.argv[3])

    elif cmd == "verify":
        if len(sys.argv) < 4:
            print("Usage: iteration_9_b.py verify <original.bin> <recompiled.bin>")
            sys.exit(1)
        tool.verify(sys.argv[2], sys.argv[3])

    else:
        print(f"Unknown command: {cmd}")
        sys.exit(1)


if __name__ == "__main__":
    main()
