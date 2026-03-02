#!/usr/bin/env python3
"""
parse_nmap.py - Parse Nmap grepable output files into a client-ready xlsx appendix.

Usage:
    python3 parse_nmap.py -f CommonPorts CommonUdpPorts -o nmap_appendix.xlsx
    python3 parse_nmap.py -f CommonPorts -f CommonUdpPorts -o nmap_appendix.xlsx

Requirements:
    pip install openpyxl
"""

import re
import argparse
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side


def parse_nmap_grepable(filepath):
    """Parse a single nmap grepable (-oG) file and return list of dicts."""
    records = []
    with open(filepath, "r") as f:
        content = f.read()

    # Find all Host lines that contain Ports
    host_blocks = re.findall(
        r"Host:\s+(\d+\.\d+\.\d+\.\d+)\s+\([^)]*\)\s+Ports:\s+(.+?)(?=Host:|\Z)",
        content,
        re.DOTALL,
    )

    for ip, ports_str in host_blocks:
        # Each port entry: port/state/protocol//service///
        port_entries = re.findall(r"(\d+)/([^/]+)/([^/]+)//([^/]*)///", ports_str)
        for port, state, proto, service in port_entries:
            records.append({
                "IP Address": ip,
                "Port": int(port),
                "Protocol": proto.upper(),
                "State": state,
                "Service": service if service else "",
            })

    return records


def build_xlsx(records, output_path):
    wb = Workbook()
    ws = wb.active
    ws.title = "Port Scan Appendix"

    # Styles
    header_font = Font(name="Arial", bold=True, color="FFFFFF", size=11)
    header_fill = PatternFill("solid", start_color="1F3864")  # dark navy
    center = Alignment(horizontal="center", vertical="center")
    left = Alignment(horizontal="left", vertical="center")

    thin = Side(style="thin", color="CCCCCC")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    alt_fill = PatternFill("solid", start_color="EEF2F7")
    white_fill = PatternFill("solid", start_color="FFFFFF")

    # State colour coding
    state_colours = {
        "open": "C6EFCE",           # green
        "filtered": "FFEB9C",       # yellow
        "open|filtered": "BDD7EE",  # blue
        "closed": "FFC7CE",         # red
    }

    headers = ["IP Address", "Port", "Protocol", "State", "Service"]
    col_widths = [18, 10, 12, 18, 22]

    # Write headers
    for col, (header, width) in enumerate(zip(headers, col_widths), start=1):
        cell = ws.cell(row=1, column=col, value=header)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = center
        cell.border = border
        ws.column_dimensions[cell.column_letter].width = width

    ws.row_dimensions[1].height = 22

    # Sort: by IP (numerically), then port, then protocol
    records_sorted = sorted(
        records,
        key=lambda r: (
            tuple(int(x) for x in r["IP Address"].split(".")),
            r["Port"],
            r["Protocol"],
        ),
    )

    # Write data rows
    for row_idx, rec in enumerate(records_sorted, start=2):
        is_alt = (row_idx % 2 == 0)
        row_fill = alt_fill if is_alt else white_fill

        for col, key in enumerate(headers, start=1):
            cell = ws.cell(row=row_idx, column=col, value=rec[key])
            cell.font = Font(name="Arial", size=10)
            cell.border = border

            if key == "State":
                state_lower = rec[key].lower()
                s_color = state_colours.get(state_lower)
                if s_color:
                    cell.fill = PatternFill("solid", start_color=s_color)
                else:
                    cell.fill = row_fill
                cell.alignment = center
            elif key in ("Port", "Protocol"):
                cell.alignment = center
                cell.fill = row_fill
            else:
                cell.alignment = left
                cell.fill = row_fill

    # Freeze header row
    ws.freeze_panes = "A2"

    # Summary sheet
    ws2 = wb.create_sheet("Summary")
    ws2["A1"] = "Summary"
    ws2["A1"].font = Font(name="Arial", bold=True, size=13, color="1F3864")

    unique_ips = sorted(set(r["IP Address"] for r in records_sorted),
                        key=lambda ip: tuple(int(x) for x in ip.split(".")))
    unique_ports = sorted(set(r["Port"] for r in records_sorted))

    stats = [
        ("Total Records", len(records_sorted)),
        ("Unique Hosts", len(unique_ips)),
        ("Unique Ports", len(unique_ports)),
        ("TCP Records", sum(1 for r in records_sorted if r["Protocol"] == "TCP")),
        ("UDP Records", sum(1 for r in records_sorted if r["Protocol"] == "UDP")),
    ]

    for i, (label, value) in enumerate(stats, start=3):
        ws2.cell(row=i, column=1, value=label).font = Font(name="Arial", bold=True, size=10)
        ws2.cell(row=i, column=2, value=value).font = Font(name="Arial", size=10)

    ws2.column_dimensions["A"].width = 20
    ws2.column_dimensions["B"].width = 10

    # Colour legend
    ws2["A10"] = "State Colour Legend"
    ws2["A10"].font = Font(name="Arial", bold=True, size=10, color="1F3864")
    for i, (state, colour) in enumerate(state_colours.items(), start=11):
        cell = ws2.cell(row=i, column=1, value=state)
        cell.fill = PatternFill("solid", start_color=colour)
        cell.font = Font(name="Arial", size=10)
        cell.border = border
        cell.alignment = center
    ws2.column_dimensions["A"].width = 20

    wb.save(output_path)
    print(f"[+] Saved: {output_path}")
    print(f"    Hosts : {len(unique_ips)}  |  Ports scanned: {len(unique_ports)}  |  Rows: {len(records_sorted)}")


def main():
    parser = argparse.ArgumentParser(description="Parse nmap grepable output to xlsx appendix")
    parser.add_argument("-f", "--files", nargs="+", required=True,
                        help="One or more nmap grepable output files (CommonPorts, CommonUdpPorts, ...)")
    parser.add_argument("-o", "--output", default="nmap_appendix.xlsx",
                        help="Output xlsx filename (default: nmap_appendix.xlsx)")
    args = parser.parse_args()

    all_records = []
    for filepath in args.files:
        records = parse_nmap_grepable(filepath)
        print(f"[+] Parsed {len(records)} entries from: {filepath}")
        all_records.extend(records)

    if not all_records:
        print("[-] No port data found. Check file format (must be nmap -oG output).")
        return

    build_xlsx(all_records, args.output)


if __name__ == "__main__":
    main()
