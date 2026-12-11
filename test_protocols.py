
from src.capture_reader import CaptureReader
from src.protocol_stats import ProtocolAnalyzer
import os

print("=" * 60)
print("       PCAP VISUAL ANALYZER")
print("       PROTOCOL ANALYSIS TEST")
print("=" * 60)

# Read capture
reader = CaptureReader(
    "data/captura_demo.pcapng"
)

packets = reader.read_capture()

# Analyze protocols
analyzer = ProtocolAnalyzer(packets)

results = analyzer.analyze()

# Display statistics
analyzer.print_report(results)

# Generate charts
pie_chart, bar_chart = analyzer.create_charts(results)

# Save charts
os.makedirs("reports", exist_ok=True)

pie_chart.write_html(
    "reports/protocol_distribution.html"
)

bar_chart.write_html(
    "reports/protocol_volume.html"
)

print("\n[SUCCESS] Protocol analysis completed!")

print("[SUCCESS] Charts saved in reports/")

print("\nGenerated files:")
print("1. protocol_distribution.html")
print("2. protocol_volume.html")
