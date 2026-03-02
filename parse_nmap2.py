#!/usr/bin/env python3
"""
parse_nmap.py - Parse Nmap grepable output files into a client-ready xlsx appendix.

Usage:
    # Single or multiple files
    python3 parse_nmap.py -f CommonPorts CommonUdpPorts -o nmap_appendix.xlsx

    # Entire directory of gnmap files
    python3 parse_nmap.py -d /path/to/scans/ -o nmap_appendix.xlsx

    # Mix both
    python3 parse_nmap.py -d ./scans -f extra_scan -o nmap_appendix.xlsx

Requirements:
    pip install openpyxl
"""

import re
import argparse
import os
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment, Border, Side


def parse_nmap_grepable(filepath):
    records = []
    with open(filepath, "r") as f:
        content = f.read()

    host_blocks = re.findall(
        r"Host:\s+(\d+\.\d+\.\d+\.\d+)\s+\([^)]*\)\s+Ports:\s+(.+?)(?=Host:|\Z)",
        content,
        re.DOTALL,
    )

    for ip, ports_str in host_blocks:
        port_entries = re.findall(r"(\d+)/([^/]+)/([^/]+)//([^/]*)///", ports_str)
        for port, state, proto, service in port_entries:
            records.append({
                "IP Address": ip,
                "Port": int(port),
                "Protocol": proto.lower(),
                "State": state,
                "Service": service if service else "",
            })

    return records


def collect_files(files, directory):
    all_files = list(files) if files else []
    if directory:
        for fname in sorted(os.listdir(directory)):
            fpath = os.path.join(directory, fname)
            if os.path.isfile(fpath):
                all_files.append(fpath)
    return all_files


def build_xlsx(records, output_path):
    wb = Workbook()
    ws = wb.active
    ws.title = "Port Scan Appendix"

    thin = Side(style="thin", color="000000")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    center = Alignment(horizontal="center", vertical="center")
    left = Alignment(horizontal="left", vertical="center")

    headers = ["IP Address", "Port", "Protocol", "State", "Service"]
    col_widths = [18, 10, 12, 18, 22]

    for col, (header, width) in enumerate(zip(headers, col_widths), start=1):
        cell = ws.cell(row=1, column=col, value=header)
        cell.font = Font(name="Arial", bold=True, size=11)
        cell.alignment = center
        cell.border = border
        ws.column_dimensions[cell.column_letter].width = width

    records_sorted = sorted(
        records,
        key=lambda r: (
            tuple(int(x) for x in r["IP Address"].split(".")),
            r["Port"],
            r["Protocol"],
        ),
    )

    for row_idx, rec in enumerate(records_sorted, start=2):
        for col, key in enumerate(headers, start=1):
            cell = ws.cell(row=row_idx, column=col, value=rec[key])
            cell.font = Font(name="Arial", size=10)
            cell.border = border
            cell.alignment = center if key in ("Port", "Protocol", "State") else left

    ws.freeze_panes = "A2"
    wb.save(output_path)

    unique_ips = set(r["IP Address"] for r in records_sorted)
    print(f"[+] Saved: {output_path}")
    print(f"    Hosts: {len(unique_ips)}  |  Rows: {len(records_sorted)}")


def main():
    parser = argparse.ArgumentParser(description="Parse nmap grepable output to xlsx appendix")
    parser.add_argument("-f", "--files", nargs="+",
                        help="One or more nmap grepable output files")
    parser.add_argument("-d", "--directory",
                        help="Directory of nmap grepable files (all files in dir are parsed)")
    parser.add_argument("-o", "--output", default="nmap_appendix.xlsx",
                        help="Output xlsx filename (default: nmap_appendix.xlsx)")
    args = parser.parse_args()

    if not args.files and not args.directory:
        parser.error("Provide at least one of -f (files) or -d (directory)")

    all_files = collect_files(args.files, args.directory)
    if not all_files:
        print("[-] No files found to parse.")
        return

    all_records = []
    for filepath in all_files:
        try:
            records = parse_nmap_grepable(filepath)
            if records:
                print(f"[+] {len(records):>5} entries  <-  {filepath}")
            else:
                print(f"[~]     0 entries (no port data found)  <-  {filepath}")
            all_records.extend(records)
        except Exception as e:
            print(f"[-] Skipping {filepath}: {e}")

    if not all_records:
        print("[-] No port data found across all files.")
        return

    build_xlsx(all_records, args.output)


if __name__ == "__main__":
    main()
