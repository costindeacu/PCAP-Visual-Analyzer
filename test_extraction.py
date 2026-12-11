
from src.capture_reader import CaptureReader
from src.extractors import TrafficExtractor
import os

print("=" * 60)
print("       PCAP VISUAL ANALYZER")
print("       DNS / HTTP / TLS EXTRACTION TEST")
print("=" * 60)

# Step 1: Read capture
reader = CaptureReader(
    "data/captura_demo.pcapng"
)

packets = reader.read_capture()

# Step 2: Extract network information
extractor = TrafficExtractor(packets)

results = extractor.analyze()

# Step 3: Display results
extractor.print_report(results)

# Step 4: Generate HTML report
os.makedirs("reports", exist_ok=True)

extractor.generate_html(
    results,
    "reports/traffic_extraction.html"
)

print("\n[SUCCESS] Extraction analysis completed!")

print("\nGenerated file:")
print("reports/traffic_extraction.html")
