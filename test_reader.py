
from src.capture_reader import CaptureReader

print("=" * 60)
print("       PCAP VISUAL ANALYZER")
print("       CAPTURE READER MODULE TEST")
print("=" * 60)

reader = CaptureReader(
    "data/captura_demo.pcapng"
)

packets = reader.read_capture()

print("\n========== FIRST 5 PACKETS ==========\n")

for packet in packets[:5]:

    print("Protocol:", packet["protocol"])
    print("Length:", packet["length"])
    print("Source IP:", packet["src_ip"])
    print("Destination IP:", packet["dst_ip"])
    print("Layers:", packet["layers"])
    print("-" * 40)

print("\n========== FINAL RESULTS ==========")

print("Total packets:", len(packets))

print(
    "Packets with source IP:",
    sum(1 for p in packets if p["src_ip"])
)

print(
    "Packets with destination IP:",
    sum(1 for p in packets if p["dst_ip"])
)

print(
    "Packets with DNS:",
    sum(1 for p in packets if p["dns_query"])
)

print(
    "Packets with HTTP:",
    sum(1 for p in packets if p["http_host"])
)

print(
    "Packets with TLS SNI:",
    sum(1 for p in packets if p["tls_sni"])
)

print("\nCAPTURE READER TEST COMPLETED!")
