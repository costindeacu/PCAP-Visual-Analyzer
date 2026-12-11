
import pyshark
import os

PCAP_FILE = "data/captura_demo.pcapng"
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"

print("=" * 55)
print("       PCAP VISUAL ANALYZER - INITIAL TEST")
print("=" * 55)

if not os.path.exists(PCAP_FILE):
    print("ERROR: PCAP file not found!")
    raise SystemExit(1)

if not os.path.exists(TSHARK_PATH):
    print("ERROR: TShark not found!")
    raise SystemExit(1)

print("PCAP:", PCAP_FILE)
print("TShark:", TSHARK_PATH)

try:
    capture = pyshark.FileCapture(
        PCAP_FILE,
        tshark_path=TSHARK_PATH,
        keep_packets=False
    )

    count = 0

    for packet in capture:
        count += 1

        if count <= 10:
            print(
                f"Packet {count}: "
                f"Protocol={packet.highest_layer}, "
                f"Length={packet.length}"
            )

    capture.close()

    print("-" * 55)
    print("TOTAL PACKETS:", count)
    print("INITIAL ANALYSIS SUCCESSFUL!")

except Exception as error:
    print("ANALYSIS ERROR:", error)
