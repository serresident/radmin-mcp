"""Disassemble read-only loaded Radmin code and map calls near crypto anchors.

Requires Capstone 5 (optional analysis dependency, not used by the manager).
Code bytes are retained only in this process, never written to a dump file.
Call destinations are heuristic entry candidates, not proven function bounds.
"""

import argparse
import bisect
import json
import sys
from collections import Counter, defaultdict

from radmin_loaded_scan import scan_loaded
from radmin_protocol import CRYPTO_ANCHORS


def analyze_code(blocks, image_base, rva=None, size=256):
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    from capstone.x86_const import X86_INS_CALL, X86_OP_IMM

    if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= 4096:
        raise ValueError("Disassembly size must be from 1 to 4096 bytes")
    if rva is not None and (not isinstance(rva, int) or isinstance(rva, bool) or rva < 0):
        raise ValueError("RVA must be a nonnegative integer")
    executable = []
    for metadata, data in blocks:
        if metadata["machine"] != "0x14c":
            raise ValueError("This analysis currently supports x86 Radmin images only")
        if metadata.get("executable"):
            executable.append((int(metadata["va"], 16), data))
    executable.sort()
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    decoder.skipdata = True
    calls = []
    decoded = 0
    for address, data in executable:
        for instruction in decoder.disasm(data, address):
            if not instruction.id:
                continue
            decoded += 1
            if instruction.id == X86_INS_CALL and instruction.operands[0].type == X86_OP_IMM:
                calls.append((instruction.address, instruction.operands[0].imm & 0xFFFFFFFF))
    inbound = defaultdict(list)
    for site, target in calls:
        inbound[target].append(site)
    targets = sorted(inbound)

    def entry_candidate(address):
        index = bisect.bisect_right(targets, address) - 1
        if index < 0:
            return None
        candidate = targets[index]
        if address - candidate > 0x4000:
            return None
        if not any(start <= candidate <= address < start + len(data) for start, data in executable):
            return None
        return candidate

    def caller_records(target):
        records = []
        for site in inbound.get(target, [])[:32]:
            parent = entry_candidate(site)
            records.append({"site_rva": hex(site - image_base),
                            "caller_entry_candidate_rva": hex(parent - image_base) if parent is not None else None,
                            "caller_entry_inbound_sites": [hex(s - image_base) for s in inbound.get(parent, [])[:16]]})
        return records

    groups = defaultdict(list)
    for start, data in executable:
        for name, pattern in CRYPTO_ANCHORS.items():
            offset, count = 0, 0
            while count < 128:
                offset = data.find(pattern, offset)
                if offset < 0:
                    break
                address = start + offset
                groups[entry_candidate(address)].append((name, address))
                count += 1
                offset += 1
    summaries = []
    for entry, hits in groups.items():
        counts = Counter(name for name, _ in hits)
        summaries.append({"entry_candidate_rva": hex(entry - image_base) if entry is not None else None,
                          "anchor_counts": dict(counts), "first_anchor_rva": hex(min(a for _, a in hits) - image_base),
                          "direct_callers": caller_records(entry) if entry is not None else [],
                          "basis": "Nearest preceding direct-call destination within the same code block; heuristic"})
    summaries.sort(key=lambda g: (-len(g["anchor_counts"]), g["first_anchor_rva"]))
    result = {"decoded_instructions": decoded, "direct_calls": len(calls),
              "crypto_entry_candidates": summaries, "linear_sweep": True,
              "caveat": "Embedded data, indirect calls, tail calls, and shared code can make this map incomplete or wrong"}
    if rva is not None:
        address = image_base + rva
        block = next(((start, data) for start, data in executable if start <= address < start + len(data)), None)
        if block is None:
            raise ValueError("Requested RVA is not in a captured read-only executable region")
        start, data = block
        content = data[address - start:address - start + size]
        # An explicitly supplied address is still not guaranteed to be an
        # instruction boundary; the output is evidence for manual inspection.
        result["requested_disassembly"] = [{"rva": hex(i.address - image_base), "mnemonic": i.mnemonic,
                                             "operands": i.op_str} for i in decoder.disasm(content, address)]
        result["requested_direct_callers"] = caller_records(address)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--deps", help="Explicit directory containing the optional Capstone dependency")
    parser.add_argument("--rva", type=lambda value: int(value, 0), help="Disassemble from an RVA, not an absolute VA")
    parser.add_argument("--size", type=lambda value: int(value, 0), default=256)
    args = parser.parse_args()
    if args.deps:
        sys.path.insert(0, args.deps)
    blocks = []
    try:
        # Validate the optional dependency before opening a target process.
        import capstone

        snapshot = scan_loaded(args.pid, lambda metadata, data: blocks.append((metadata, data)))
        base = int(snapshot["image_base"], 16)
        result = analyze_code(blocks, base, args.rva, args.size)
    except (ImportError, OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps({"pid": args.pid, "image_base": hex(base), "capstone_version": capstone.__version__,
                      "process_modified": False, **result}, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
